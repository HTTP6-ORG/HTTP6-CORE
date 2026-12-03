package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	maxHeaders = 16 * 1024
	maxBody    = 64 * 1024
	ioTimeout  = 10 * time.Second
)

type workerRequest struct {
	Method  string              `json:"method"`
	Target  string              `json:"target"`
	Headers map[string][]string `json:"headers"`
	Body    []byte              `json:"body"`
}

type workerResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    []byte            `json:"body"`
}

// One worker owns the resource, including replay and commit state.
type worker struct {
	mutex  sync.Mutex
	input  *json.Encoder
	output *bufio.Scanner
	failed bool
}

func startWorker(ctx context.Context, args []string) (*worker, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	command := exec.CommandContext(ctx, args[0], args[1:]...)
	command.Stderr = os.Stderr
	stdin, err := command.StdinPipe()
	if err != nil {
		cancel()
		return nil, nil, err
	}
	stdout, err := command.StdoutPipe()
	if err == nil {
		err = command.Start()
	}
	if err != nil {
		cancel()
		return nil, nil, err
	}
	output := bufio.NewScanner(stdout)
	output.Buffer(make([]byte, 4096), 2*maxBody+maxHeaders)
	closeWorker := func() {
		cancel()
		_ = command.Wait()
	}
	return &worker{input: json.NewEncoder(stdin), output: output}, closeWorker, nil
}

func (w *worker) exchange(request workerRequest) (workerResponse, error) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	var response workerResponse
	if w.failed {
		return response, errors.New("worker connection closed")
	}
	if err := w.input.Encode(request); err != nil {
		w.failed = true
		return response, err
	}
	if !w.output.Scan() {
		w.failed = true
		return response, errors.New("could not read a bounded worker response")
	}
	if err := json.Unmarshal(w.output.Bytes(), &response); err != nil {
		w.failed = true
		return response, err
	}
	if response.Status < 200 || response.Status > 599 || len(response.Body) > maxBody {
		w.failed = true
		return response, errors.New("worker response exceeded protocol limits")
	}
	return response, nil
}

type dispatch func(http.ResponseWriter, *http.Request, []byte)

func reject(w http.ResponseWriter, status int) {
	w.Header().Set("Cache-Control", "private, no-store")
	http.Error(w, http.StatusText(status), status)
}

func guarded(authority string, next dispatch) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.Host != authority ||
			(r.URL.Scheme != "" && r.URL.Scheme != "https") {
			reject(w, http.StatusMisdirectedRequest)
			return
		}
		if hosts := r.Header.Values("Host"); len(hosts) > 1 || (len(hosts) == 1 && hosts[0] != authority) {
			reject(w, http.StatusMisdirectedRequest)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			reject(w, http.StatusMethodNotAllowed)
			return
		}
		if len(r.Header.Values("Early-Data")) > 0 {
			reject(w, http.StatusTooEarly)
			return
		}
		if !strings.HasPrefix(r.RequestURI, "/") || strings.HasPrefix(r.RequestURI, "//") ||
			r.RequestURI != r.URL.EscapedPath() || r.ContentLength < 0 ||
			len(r.TransferEncoding) > 0 || len(r.Trailer) > 0 ||
			len(r.Header.Values("Trailer")) > 0 || len(r.Header.Values("Content-Encoding")) > 0 {
			reject(w, http.StatusBadRequest)
			return
		}
		for _, value := range r.Header.Values("Connection") {
			if !strings.EqualFold(value, "close") && !strings.EqualFold(value, "keep-alive") {
				reject(w, http.StatusBadRequest)
				return
			}
		}
		headerSize := len(r.Host) + len(r.Method) + len(r.RequestURI)
		for name, values := range r.Header {
			for _, value := range values {
				headerSize += len(name) + len(value) + 4
			}
		}
		if headerSize > maxHeaders {
			reject(w, http.StatusRequestHeaderFieldsTooLarge)
			return
		}
		if r.ContentLength > maxBody {
			reject(w, http.StatusRequestEntityTooLarge)
			return
		}
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now().Add(ioTimeout))
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil || int64(len(body)) != r.ContentLength || len(r.Trailer) > 0 {
			reject(w, http.StatusBadRequest)
			return
		}
		next(w, r, body)
	})
}

func origin(worker *worker) dispatch {
	return func(w http.ResponseWriter, r *http.Request, body []byte) {
		headers := make(map[string][]string, len(r.Header))
		for name, values := range r.Header {
			headers[strings.ToLower(name)] = values
		}
		response, err := worker.exchange(workerRequest{
			Method: r.Method, Target: "https://" + r.Host + r.RequestURI, Headers: headers, Body: body,
		})
		if err != nil {
			reject(w, http.StatusServiceUnavailable)
			return
		}
		for name, value := range response.Headers {
			w.Header().Set(name, value)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(response.Body)))
		w.WriteHeader(response.Status)
		_, _ = w.Write(response.Body)
	}
}

func loopbackAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	return err == nil && net.ParseIP(host).IsLoopback()
}

func proxy(authority, upstream, caFile string, stripAuthority, dropFirstChargeReply bool) (dispatch, error) {
	target, err := url.Parse(upstream)
	if err != nil || target.Scheme != "https" || !loopbackAddress(target.Host) ||
		target.Path != "" || target.RawQuery != "" || target.Fragment != "" || target.User != nil {
		return nil, errors.New("upstream must be an HTTPS loopback host and port")
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("upstream CA file contains no certificates")
	}
	var dropped atomic.Bool
	forward := &httputil.ReverseProxy{
		Transport: &http.Transport{
			TLSClientConfig:       &tls.Config{ServerName: authority, RootCAs: roots, MinVersion: tls.VersionTLS13},
			ResponseHeaderTimeout: ioTimeout,
			DisableCompression:    true,
		},
		Rewrite: func(request *httputil.ProxyRequest) {
			request.Out.URL.Scheme = target.Scheme
			request.Out.URL.Host = target.Host
			request.Out.Host = request.In.Host
			if stripAuthority {
				request.Out.Header.Del("HTTP6-Authority")
			}
		},
		ModifyResponse: func(response *http.Response) error {
			if dropFirstChargeReply && response.Request.URL.Path == "/charge" &&
				response.StatusCode == http.StatusOK && dropped.CompareAndSwap(false, true) {
				_ = response.Body.Close()
				// The origin has committed. Abort the downstream stream before sending its response.
				panic(http.ErrAbortHandler)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			reject(w, http.StatusBadGateway)
		},
	}
	return func(w http.ResponseWriter, r *http.Request, body []byte) {
		ctx, cancel := context.WithTimeout(r.Context(), ioTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		r.Body = io.NopCloser(bytes.NewReader(body))
		forward.ServeHTTP(w, r)
	}, nil
}

func run(ctx context.Context) error {
	listen := flag.String("listen", "127.0.0.1:0", "loopback TCP and UDP host:port")
	authority := flag.String("authority", "compute.example", "logical HTTPS host used in signed targets")
	certificateFile := flag.String("cert", "", "server certificate PEM file")
	keyFile := flag.String("key", "", "server key PEM file")
	upstream := flag.String("upstream", "", "in proxy mode, HTTPS loopback origin address")
	caFile := flag.String("upstream-ca", "", "in proxy mode, the origin's trusted certificate authority PEM file")
	strip := flag.Bool("strip-authority", false, "in proxy mode, omit the HTTP6-Authority field for the rejection check")
	dropReply := flag.Bool("drop-first-charge-reply", false, "in proxy mode, abort the first successful /charge reply")
	flag.Parse()
	workerArgs := flag.Args()
	if !loopbackAddress(*listen) || *authority == "" || strings.ContainsAny(*authority, ":/?#@ ") {
		return errors.New("a loopback listener and a bare logical authority are required")
	}
	if (*upstream == "") == (len(workerArgs) == 0) || (*upstream == "" && (*strip || *dropReply || *caFile != "")) {
		return errors.New("supply either a worker command or the proxy upstream flags")
	}
	certificate, err := tls.LoadX509KeyPair(*certificateFile, *keyFile)
	if err != nil {
		return err
	}
	config := &tls.Config{
		Certificates:           []tls.Certificate{certificate},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	var handler dispatch
	if *upstream == "" {
		process, closeWorker, err := startWorker(ctx, workerArgs)
		if err != nil {
			return err
		}
		defer closeWorker()
		handler = origin(process)
	} else {
		handler, err = proxy(*authority, *upstream, *caFile, *strip, *dropReply)
		if err != nil {
			return err
		}
	}
	tcp, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		return err
	}
	defer udp.Close()
	guard := guarded(*authority, handler)
	httpServer := &http.Server{
		Handler: guard, TLSConfig: config.Clone(), MaxHeaderBytes: maxHeaders,
		ReadHeaderTimeout: ioTimeout, ReadTimeout: ioTimeout, WriteTimeout: ioTimeout,
	}
	quicServer := &http3.Server{
		Handler: guard, TLSConfig: config.Clone(), QUICConfig: &quic.Config{Allow0RTT: false},
		MaxHeaderBytes: maxHeaders, IdleTimeout: ioTimeout,
	}
	defer httpServer.Close()
	defer quicServer.Close()
	failed := make(chan error, 2)
	go func() { failed <- httpServer.ServeTLS(tcp, "", "") }()
	go func() { failed <- quicServer.Serve(udp) }()
	if err := json.NewEncoder(os.Stdout).Encode(map[string]string{"address": tcp.Addr().String()}); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		return err
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
