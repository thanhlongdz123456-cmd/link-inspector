# Link Inspector 2.0

Công cụ phân tích chuỗi chuyển hướng HTTP thông thường.

## Điểm mới
- Hiển thị mã HTTP, loại nội dung, thời gian phản hồi và từng bước chuyển hướng.
- Nhận diện phản hồi thường gặp như yêu cầu đăng nhập (401), từ chối truy cập (403), giới hạn yêu cầu (429) và lỗi máy chủ.
- Phát hiện vòng lặp chuyển hướng.
- Giới hạn số lần yêu cầu và kích thước dữ liệu đầu vào.
- Thêm một số HTTP security headers.

## Giới hạn
Không vượt CAPTCHA, đăng nhập, xác minh con người, paywall, quảng cáo bắt buộc hoặc cơ chế kiểm soát truy cập. Công cụ không chạy JavaScript trên trang đích nên không thể xác định mọi kiểu chuyển hướng phía trình duyệt.

## Triển khai Render
1. Giải nén gói này.
2. Tải toàn bộ nội dung bên trong lên repository GitHub (thay thế các file cũ).
3. Render sẽ tự động deploy sau commit; nếu không, vào Manual Deploy → Deploy latest commit.
4. Mở URL `onrender.com` của dịch vụ.

Yêu cầu Node.js 18 trở lên.
