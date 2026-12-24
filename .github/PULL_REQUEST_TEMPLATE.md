## Thay đổi gì, vì sao?

## Kiểm tra
- [ ] `dotnet build SentinelLite.slnx` không có cảnh báo
- [ ] `dotnet test --solution SentinelLite.slnx` không có test trượt
- [ ] Không chạy thử kill/disable/hardening/vá trên máy thật (chỉ dùng bản giả hoặc máy ảo)
- [ ] Nếu sửa `catalog/`: đã chạy `dotnet run tools/VerifyCatalog.cs` và commit báo cáo
