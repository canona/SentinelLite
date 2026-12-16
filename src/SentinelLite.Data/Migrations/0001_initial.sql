-- SentinelLite schema v1. Mọi thời điểm lưu dạng ISO-8601 UTC (TEXT). Không lưu secret.

-- Cache chữ ký theo danh tính file. Cache KHÔNG có nghĩa "an toàn vĩnh viễn": file đổi → khóa đổi → kiểm tra lại.
CREATE TABLE FileSignatureCache (
    Id                INTEGER PRIMARY KEY,
    NormalizedPath    TEXT    NOT NULL,
    FileSize          INTEGER NOT NULL,
    LastWriteUtc      TEXT    NOT NULL,
    Sha256            TEXT    NOT NULL,
    Status            INTEGER NOT NULL,          -- SignatureStatus
    SignerSubject     TEXT,
    IsOsVendorSigner  INTEGER NOT NULL DEFAULT 0,
    Detail            TEXT,
    CheckedUtc        TEXT    NOT NULL,
    UNIQUE (NormalizedPath, FileSize, LastWriteUtc, Sha256)
);
CREATE INDEX IX_FileSignatureCache_Path ON FileSignatureCache (NormalizedPath);

CREATE TABLE ScanRuns (
    Id                 INTEGER PRIMARY KEY,
    Mode               INTEGER NOT NULL,         -- ScanMode
    StartedUtc         TEXT    NOT NULL,
    CompletedUtc       TEXT,
    Status             TEXT    NOT NULL,         -- Running | Completed | Cancelled | Failed
    AppVersion         TEXT    NOT NULL,
    SecurityScore      INTEGER,
    ScoreBreakdownJson TEXT,
    ItemCount          INTEGER NOT NULL DEFAULT 0,
    DurationMs         INTEGER,
    Notes              TEXT
);
CREATE INDEX IX_ScanRuns_Started ON ScanRuns (StartedUtc DESC);

-- Kết quả từng lần quét (persistence/tiến trình/service...). Xóa ScanRun → xóa Findings.
CREATE TABLE Findings (
    Id                 INTEGER PRIMARY KEY,
    ScanRunId          INTEGER NOT NULL REFERENCES ScanRuns (Id) ON DELETE CASCADE,
    Kind               INTEGER NOT NULL,         -- AutorunKind
    Name               TEXT    NOT NULL,
    DisplayName        TEXT,
    Mechanism          TEXT,
    ExecutablePath     TEXT,
    CommandLineMasked  TEXT,                     -- đã mask secret
    HostedModulePath   TEXT,
    RunAs              TEXT,
    ProcessId          INTEGER,
    Location           TEXT,
    SignatureStatus    INTEGER NOT NULL,
    SignerSubject      TEXT,
    Sha256             TEXT,
    RiskScore          INTEGER NOT NULL,
    RiskLevel          INTEGER NOT NULL,
    ReasonsJson        TEXT    NOT NULL,         -- [{code, points, description}]
    IsWhitelisted      INTEGER NOT NULL DEFAULT 0,
    AccessNote         TEXT
);
CREATE INDEX IX_Findings_Run ON Findings (ScanRunId, RiskScore DESC);

-- Whitelist theo bộ ba (đường dẫn + SHA-256 + signer). Hash đổi → không còn khớp → cảnh báo lại.
CREATE TABLE Whitelist (
    Id             INTEGER PRIMARY KEY,
    NormalizedPath TEXT NOT NULL,
    Sha256         TEXT NOT NULL,
    SignerSubject  TEXT NOT NULL DEFAULT '',     -- '' = không có signer (unsigned)
    Reason         TEXT NOT NULL,
    CreatedUtc     TEXT NOT NULL,
    ExpiresUtc     TEXT,
    UNIQUE (NormalizedPath, Sha256, SignerSubject)
);

CREATE TABLE SoftwareInventory (
    Id                INTEGER PRIMARY KEY,
    ScanRunId         INTEGER NOT NULL REFERENCES ScanRuns (Id) ON DELETE CASCADE,
    DisplayName       TEXT    NOT NULL,
    Publisher         TEXT,
    DisplayVersion    TEXT,
    InstallDate       TEXT,
    InstallLocation   TEXT,
    Source            TEXT    NOT NULL,
    IsSystemComponent INTEGER NOT NULL DEFAULT 0,
    CatalogProductId  TEXT,
    MatchConfidence   INTEGER NOT NULL DEFAULT 0 -- MatchConfidence
);
CREATE INDEX IX_SoftwareInventory_Run ON SoftwareInventory (ScanRunId);

CREATE TABLE ProductCatalogMeta (
    Id             INTEGER PRIMARY KEY CHECK (Id = 1),
    SchemaVersion  INTEGER NOT NULL,
    CatalogVersion TEXT    NOT NULL,
    ReleaseDate    TEXT    NOT NULL,
    ProductCount   INTEGER NOT NULL,
    VerifiedCount  INTEGER NOT NULL,
    LoadedUtc      TEXT    NOT NULL
);

-- Cache NVD: CVE đầy đủ (configurations để tự đánh giá dải phiên bản) + quan hệ CPE↔CVE + trạng thái đồng bộ theo CPE.
CREATE TABLE NvdCves (
    CveId            TEXT PRIMARY KEY,
    PublishedUtc     TEXT,
    LastModifiedUtc  TEXT NOT NULL,
    VulnStatus       TEXT,
    CvssScore        REAL,
    CvssSeverity     TEXT,
    CvssVector       TEXT,
    CvssVersion      TEXT,
    Summary          TEXT,
    ConfigurationsJson TEXT NOT NULL,
    ReferencesJson   TEXT,
    FetchedUtc       TEXT NOT NULL
);

CREATE TABLE NvdCpeCves (
    Cpe   TEXT NOT NULL,
    CveId TEXT NOT NULL REFERENCES NvdCves (CveId) ON DELETE CASCADE,
    PRIMARY KEY (Cpe, CveId)
);

CREATE TABLE NvdCpeSync (
    Cpe             TEXT PRIMARY KEY,
    LastFullSyncUtc TEXT,
    LastSyncUtc     TEXT NOT NULL,
    TotalResults    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE CveMatches (
    Id               INTEGER PRIMARY KEY,
    ScanRunId        INTEGER REFERENCES ScanRuns (Id) ON DELETE CASCADE,
    ProductId        TEXT    NOT NULL,
    InstalledVersion TEXT    NOT NULL,
    CveId            TEXT    NOT NULL,
    Confidence       INTEGER NOT NULL,           -- MatchConfidence
    CvssScore        REAL,
    CvssSeverity     TEXT,
    InCisaKev        INTEGER NOT NULL DEFAULT 0,
    FixedVersionHint TEXT,
    DataAsOfUtc      TEXT    NOT NULL,
    MatchedUtc       TEXT    NOT NULL
);
CREATE INDEX IX_CveMatches_Run ON CveMatches (ScanRunId);

CREATE TABLE KevEntries (
    CveId                      TEXT PRIMARY KEY,
    VendorProject              TEXT,
    Product                    TEXT,
    VulnerabilityName          TEXT,
    DateAdded                  TEXT,
    ShortDescription           TEXT,
    RequiredAction             TEXT,
    DueDate                    TEXT,
    KnownRansomwareCampaignUse TEXT,
    CatalogVersion             TEXT
);

CREATE TABLE FeedSyncState (
    Source         INTEGER PRIMARY KEY,          -- DataSourceKind
    Enabled        INTEGER NOT NULL DEFAULT 1,
    LastAttemptUtc TEXT,
    LastSuccessUtc TEXT,
    LastError      TEXT,
    ETag           TEXT,
    LastModified   TEXT,
    FeedVersion    TEXT,
    ItemCount      INTEGER
);

CREATE TABLE NcscFeedItems (
    Id           TEXT PRIMARY KEY,               -- guid/link
    Title        TEXT NOT NULL,
    Link         TEXT,
    PublishedUtc TEXT,
    Summary      TEXT,
    FetchedUtc   TEXT NOT NULL
);

CREATE TABLE PatchHistory (
    Id              INTEGER PRIMARY KEY,
    StartedUtc      TEXT    NOT NULL,
    CompletedUtc    TEXT,
    Channel         TEXT    NOT NULL,            -- kênh vá do nền tảng định nghĩa (Windows: winget | wua)
    ProductId       TEXT,
    PackageOrKb     TEXT    NOT NULL,
    FromVersion     TEXT,
    ToVersion       TEXT,
    VerifiedVersion TEXT,                        -- phiên bản đọc lại sau khi vá
    ExitCode        INTEGER,
    Result          TEXT    NOT NULL,            -- Succeeded | AlreadyLatest | RestartRequired | AppRunning | Failed | Cancelled
    RestartRequired INTEGER NOT NULL DEFAULT 0,
    LogExcerpt      TEXT
);

CREATE TABLE BackupHistory (
    Id             INTEGER PRIMARY KEY,
    CreatedUtc     TEXT NOT NULL,
    Code           TEXT NOT NULL,                -- mã hardening / start type service... (do nền tảng định nghĩa)
    Target         TEXT,
    BackupPath     TEXT NOT NULL,
    StateJson      TEXT NOT NULL,
    RolledBackUtc  TEXT,
    RollbackResult TEXT
);

-- Audit log mọi hành động thay đổi hệ thống. Không ghi secret.
CREATE TABLE AuditLog (
    Id           INTEGER PRIMARY KEY,
    TimestampUtc TEXT    NOT NULL,
    Action       TEXT    NOT NULL,
    Target       TEXT    NOT NULL,
    Result       TEXT    NOT NULL,
    ExitCode     INTEGER,
    BackupPath   TEXT,
    Elevated     INTEGER NOT NULL DEFAULT 0,
    Details      TEXT
);
CREATE INDEX IX_AuditLog_Time ON AuditLog (TimestampUtc DESC);

CREATE TABLE Settings (
    Key        TEXT PRIMARY KEY,
    Value      TEXT,
    UpdatedUtc TEXT NOT NULL
);
