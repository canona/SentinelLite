# Changelog

## [Unreleased]

### Giai đoạn 1: Khởi tạo (2026-12-16)
- Solution .NET 10: `SentinelLite.Core`, `SentinelLite.Infrastructure.Windows`, `SentinelLite.Data`, `SentinelLite.App` (WPF), `SentinelLite.Tests` (xUnit v3).
- Build chung: Nullable, warnings as errors, analyzers latest-recommended, Central Package Management, chỉ nguồn nuget.org.
- Core: model miền (chữ ký 5 trạng thái, risk, finding, inventory, hardening, network, CVE), interface provider, hợp đồng elevated-action (allowlist enum, nonce, hạn 2 phút), model + validator catalog.
- Data: schema SQLite v1 (17 bảng), migration theo `user_version`, WAL + foreign_keys, cách ly DB hỏng sang `.bak-timestamp`.
- App: `Program.Main` rẽ nhánh `--elevated-action` trước WPF/DI/mutex; manifest `asInvoker`, PerMonitorV2 DPI; single-instance; khung cửa sổ tối.
- `catalog/product-catalog.json`: 32 sản phẩm, kiểm chứng bằng `tools/VerifyCatalog.cs` (winget show, NVD CPE/CVE API, HTTPS).
- Tài liệu: README, CLAUDE.md, docs/architecture.md, docs/product-catalog.md.
