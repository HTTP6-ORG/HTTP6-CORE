"""File-backed authority, resource, and independently restorable keeper for the public trial."""
from contextlib import closing, contextmanager
from pathlib import Path
import json
import sqlite3
from wire import canonical, digest, require

AUTH = """
CREATE TABLE policy(id INTEGER PRIMARY KEY CHECK(id=1), epoch INT, fence INT, revoked INT);
INSERT INTO policy VALUES(1,1,1,0);
CREATE TABLE generation(holder TEXT PRIMARY KEY, gen INT, kid TEXT UNIQUE);
CREATE TABLE grants(id TEXT PRIMARY KEY, compact TEXT);
CREATE TABLE challenges(id TEXT PRIMARY KEY);
CREATE TABLE records(kid TEXT, gen INT, record TEXT, PRIMARY KEY(kid,gen,record));
CREATE TABLE operations(op TEXT PRIMARY KEY, holder TEXT, root TEXT, intent TEXT, pid TEXT UNIQUE,
                        permit TEXT, units INT, status TEXT CHECK(status IN ('reserved','uncertain','settled','closed')));
"""
RESOURCE = """
CREATE TABLE gates(id INTEGER PRIMARY KEY CHECK(id=1), epoch INT, fence INT, held INT, connected INT, allowCharge INT);
INSERT INTO gates VALUES(1,1,1,0,1,1);
CREATE TABLE generation(holder TEXT PRIMARY KEY, gen INT, kid TEXT UNIQUE);
CREATE TABLE accepted(op TEXT PRIMARY KEY, pid TEXT UNIQUE, compact TEXT);
CREATE TABLE terminal(op TEXT PRIMARY KEY, kind TEXT CHECK(kind IN ('outcome','closure')),
                      units INT, compact TEXT, at INT, rowID TEXT UNIQUE,
                      CHECK((kind='outcome' AND rowID IS NOT NULL) OR (kind='closure' AND rowID IS NULL)));
CREATE TABLE egress(record TEXT PRIMARY KEY, payload TEXT);
CREATE TABLE routes(route TEXT, op TEXT, action TEXT, decision TEXT);
"""
KEEPER = """
CREATE TABLE journal(seq INTEGER PRIMARY KEY, parent TEXT, digest TEXT, image TEXT);
CREATE TABLE seals(seq INTEGER PRIMARY KEY, compact TEXT, journalSeq INT, journalDigest TEXT);
"""
TABLES = ("policy","generation","grants","challenges","records","operations")


def connection(path, read_only=False):
    target = path.resolve().as_uri() + "?mode=ro" if read_only else str(path)
    db = sqlite3.connect(target, uri=read_only, isolation_level=None, timeout=15)
    db.row_factory = sqlite3.Row
    return db


def rows(db, query, args=()):
    return [list(row) for row in db.execute(query,args)]


def backup(source, target):
    with closing(connection(source, True)) as reader, closing(connection(target)) as writer:
        reader.backup(writer)


class Store:
    def __init__(self, directory, fixtures):
        self.folder = Path(directory)
        self.folder.mkdir(parents=True, exist_ok=False)
        self.primary, self.resource, self.keeper = (self.folder/k for k in ("authority.sqlite","provider.sqlite","keeper.sqlite"))
        self.ceiling = fixtures["authorityCeiling"]
        for path, ddl in ((self.primary, AUTH),(self.resource, RESOURCE),(self.keeper, KEEPER)):
            with closing(connection(path)) as db:
                db.executescript(ddl)
                if path != self.keeper:
                    db.executemany("INSERT INTO generation VALUES(?,?,?)",fixtures["generations"])
        # Calibrate the actual egress observer with a synthetic row, then clear the isolated test account.
        with closing(connection(self.resource)) as db:
            db.execute("INSERT INTO egress VALUES('observer-test','fixture')")
        self.sentinel = self.resource_observation()["releasedRecords"]
        require(self.sentinel == 1, "egress observer could not see sentinel")
        with closing(connection(self.resource)) as db:
            db.execute("DELETE FROM egress WHERE record='observer-test'")
        require(self.resource_observation()["releasedRecords"] == 0, "initial disclosure count")
        with self.transaction() as db:
            self.remember(db)

    @contextmanager
    def transaction(self):
        with closing(connection(self.primary)) as db:
            db.execute("ATTACH DATABASE ? AS provider",(str(self.resource),))
            db.execute("ATTACH DATABASE ? AS keeper",(str(self.keeper),))
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    @contextmanager
    def provider_transaction(self):
        # Commit and no-effect closure must work without the authority connection.
        with closing(connection(self.resource)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def resource_observation(self):
        with closing(connection(self.resource, True)) as db:
            return {"rows":rows(db,"SELECT op,units FROM terminal WHERE kind='outcome' ORDER BY op"),
                    "releasedRecords":db.execute("SELECT COUNT(*) FROM egress").fetchone()[0],
                    "terminalEvidence":rows(db,"SELECT op,kind,units,at,rowID,compact FROM terminal ORDER BY op"),
                    "routes":rows(db,"SELECT route,op,action,decision FROM routes ORDER BY rowid")}

    @staticmethod
    def credits(db):
        q = """SELECT COALESCE(SUM(CASE WHEN status IN ('reserved','uncertain') THEN units ELSE 0 END),0),
                      COALESCE(SUM(CASE WHEN status='settled' THEN units ELSE 0 END),0),
                      COUNT(CASE WHEN status='settled' THEN 1 END) FROM operations"""
        return tuple(db.execute(q).fetchone())

    def observe(self):
        observed = self.resource_observation()
        with closing(connection(self.resource, True)) as provider:
            held = bool(provider.execute("SELECT held FROM gates").fetchone()[0])
        with closing(connection(self.primary, True)) as db:
            reserved, settled, count = self.credits(db)
            epoch, revoked = db.execute("SELECT epoch,revoked FROM policy").fetchone()
            grants = [r[0] for r in db.execute("SELECT id FROM grants ORDER BY id")]
        return {"available":None if held else self.ceiling-reserved-settled, "reserved":None if held else reserved,
                "settled":None if held else settled, "settlements":None if held else count,
                "hold":held, "epoch":epoch, "grants":None if held else grants,
                "revoked":None if held else bool(revoked), "rows":observed["rows"],
                "releasedRecords":observed["releasedRecords"]}

    @staticmethod
    def image(db):
        return {table:rows(db,"SELECT * FROM main."+table+" ORDER BY rowid") for table in TABLES}

    def remember(self, db):
        # Hash-chain authority snapshots on the keeper before acknowledging a change.
        image = canonical(self.image(db)).decode("ascii")
        prev = db.execute("SELECT digest,image FROM keeper.journal ORDER BY seq DESC LIMIT 1").fetchone()
        if prev is not None and prev["image"] == image:
            return
        parent = prev["digest"] if prev else "0"*64
        fingerprint = digest(canonical([parent,image]))
        db.execute("INSERT INTO keeper.journal(parent,digest,image) VALUES(?,?,?)",(parent,fingerprint,image))

    @staticmethod
    def projection(db):
        epoch, fence, revoked = db.execute("SELECT epoch,fence,revoked FROM policy").fetchone()
        ops = rows(db,"SELECT op,holder,root,intent,pid,permit,units,status FROM operations ORDER BY op")
        for op in ops:
            op[5] = digest(op[5].encode("ascii"))
        terminal = rows(db,"SELECT op,kind,compact FROM provider.terminal ORDER BY op")
        def terminal_hashes(kind):
            return [[k,digest(compact.encode("ascii"))] for k,t,compact in terminal if t == kind]
        return {"epoch":epoch, "fence":fence, "revoked":bool(revoked),
                "challenges":[r[0] for r in db.execute("SELECT id FROM challenges ORDER BY id")],
                "grants":sorted(digest(r[0].encode("ascii")) for r in db.execute("SELECT compact FROM grants")),
                "generations":rows(db,"SELECT holder,gen,kid FROM generation ORDER BY holder"),
                "records":sorted(rows(db,"SELECT kid,gen,record FROM records"),key=canonical),
                "operations":ops,"rows":terminal_hashes("outcome"),"closures":terminal_hashes("closure")}

    def snapshot(self, label):
        require(label.isalnum(),"snapshot name")
        path = self.folder/("snapshot-"+label+".sqlite")
        require(not path.exists(),"snapshot already exists")
        backup(self.primary,path)
        return "SAVED"

    def restore_primary(self, label):
        require(label.isalnum(), "snapshot name")
        path = self.folder/("snapshot-"+label+".sqlite")
        require(path.is_file(), "unknown snapshot")
        with self.provider_transaction() as db:
            db.execute("UPDATE gates SET held=1")
        backup(path,self.primary)
        return "HELD"

    def seal(self, db, compact, claim):
        require(digest(canonical(self.projection(db))) == claim["head"], "checkpoint state mismatch")
        previous = db.execute("SELECT MAX(seq) FROM keeper.seals").fetchone()[0]
        require(previous is None or claim["seq"] > previous,"stale checkpoint")
        self.remember(db)
        journal = db.execute("SELECT seq,digest FROM keeper.journal ORDER BY seq DESC LIMIT 1").fetchone()
        db.execute("INSERT INTO keeper.seals VALUES(?,?,?,?)",(claim["seq"],compact,*journal))
        return "ANCHORED"

    def recover(self, db, compact, checkpoint, auth, journal_available):
        gate = db.execute("SELECT held FROM provider.gates").fetchone()[0]
        latest = db.execute("SELECT * FROM keeper.seals ORDER BY seq DESC LIMIT 1").fetchone()
        if not (gate and journal_available and latest and latest["compact"] == compact and
                auth["checkpointHash"] == digest(compact.encode("ascii")) and
                auth["nextEpoch"] == checkpoint["epoch"]+1 and
                all(auth[k] == checkpoint[k] for k in ("account","root","service"))):
            return "HELD"
        parent, record = "0"*64, None
        for record in db.execute("SELECT * FROM keeper.journal ORDER BY seq"):
            if record["parent"] != parent or record["digest"] != digest(canonical([parent,record["image"]])):
                return "HELD"
            parent = record["digest"]
        if record is None or record["seq"] != latest["journalSeq"] or parent != latest["journalDigest"]:
            return "HELD"
        saved = json.loads(record["image"])
        db.execute("SAVEPOINT restore_image")
        for table in TABLES:
            db.execute("DELETE FROM main."+table)
            values = saved[table]
            if values:
                placeholders = ",".join("?" for _ in values[0])
                db.executemany(f"INSERT INTO main.{table} VALUES({placeholders})",values)
        if digest(canonical(self.projection(db))) != checkpoint["head"]:
            db.execute("ROLLBACK TO restore_image")
            db.execute("RELEASE restore_image")
            return "HELD"
        db.execute("RELEASE restore_image")
        db.execute("UPDATE policy SET epoch=?,fence=fence+1",(auth["nextEpoch"],))
        db.execute("UPDATE provider.gates SET epoch=?,fence=(SELECT fence FROM policy),held=0",(auth["nextEpoch"],))
        for table in ("main.generation","main.grants","provider.generation","provider.accepted"):
            db.execute("DELETE FROM "+table)
        self.remember(db)
        return "RECOVERED"

