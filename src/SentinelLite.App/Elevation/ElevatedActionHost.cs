using SentinelLite.Infrastructure.Windows.Elevation;

namespace SentinelLite.App.Elevation;

/// <summary>
/// Nhánh chạy trong tiến trình đã nâng quyền (UAC). Khung kiến trúc – phần kiểm chứng
/// (schema chặt, nonce + hạn 2 phút, allowlist, kiểm chứng lại đối tượng, hộp thoại xác nhận cuối,
/// file kết quả tên ngẫu nhiên) được hiện thực ở Giai đoạn 2–3.
/// </summary>
internal static class ElevatedActionHost
{
    public static int Run(string requestFilePath)
    {
        _ = requestFilePath;
        // Giai đoạn 1: chưa nhận hành động nào → từ chối an toàn.
        return ElevatedExitCodes.InvalidRequest;
    }
}
