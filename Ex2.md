# BÀI 2: Tối ưu Prompt – Bảo mật thông tin nhạy cảm

## 1. Đáp án: Prompt sau khi tối ưu

```text
Hãy viết cho tôi một class Java tên là VNPayPaymentService để xử lý thanh toán trực tuyến qua VNPay trong môi trường sandbox.

Yêu cầu bắt buộc về bảo mật:
- Tuyệt đối không hardcode API Key, HASH_SECRET, token, mật khẩu hoặc bất kỳ thông tin nhạy cảm nào trong mã nguồn.
- Khóa bí mật VNPay phải được đọc từ biến môi trường bằng System.getenv("VNPAY_HASH_SECRET").
- URL thanh toán VNPay có thể đọc từ biến môi trường System.getenv("VNPAY_URL"), nếu không có thì dùng URL sandbox mặc định: https://sandbox.vnpayment.vn/paymentv2/vpcpay.html.
- Nếu biến môi trường VNPAY_HASH_SECRET bị thiếu, null hoặc rỗng thì phải ném IllegalStateException để ngăn hệ thống chạy trong trạng thái không an toàn.

Yêu cầu kỹ thuật:
- Viết mã Java hoàn chỉnh, rõ ràng, có thể tái sử dụng.
- Có method tạo URL thanh toán VNPay từ các tham số giao dịch như mã đơn hàng, số tiền, mô tả giao dịch, IP người dùng và returnUrl.
- Có logic tạo chữ ký bảo mật HMAC-SHA512 bằng HASH_SECRET lấy từ biến môi trường.
- Không in secret ra log, không trả secret về response, không ghi secret vào comment.
```

---

## 2. Mã nguồn Java hoàn chỉnh, an toàn

```java
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

public class VNPayPaymentService {

    private static final String ENV_HASH_SECRET = "VNPAY_HASH_SECRET";
    private static final String ENV_VNP_URL = "VNPAY_URL";

    private static final String DEFAULT_VNP_URL = "https://sandbox.vnpayment.vn/paymentv2/vpcpay.html";
    private static final String VNP_VERSION = "2.1.0";
    private static final String VNP_COMMAND = "pay";
    private static final String VNP_ORDER_TYPE = "other";
    private static final String VNP_CURR_CODE = "VND";
    private static final String VNP_LOCALE = "vn";

    private final String hashSecret;
    private final String vnpUrl;
    private final String tmnCode;

    public VNPayPaymentService(String tmnCode) {
        this.hashSecret = loadRequiredEnv(ENV_HASH_SECRET);
        this.vnpUrl = loadOptionalEnv(ENV_VNP_URL, DEFAULT_VNP_URL);
        this.tmnCode = validateRequiredValue(tmnCode, "VNPay terminal code không được null hoặc rỗng");
    }

    public String createPaymentUrl(
            String orderId,
            long amount,
            String orderInfo,
            String userIpAddress,
            String returnUrl
    ) {
        validateRequiredValue(orderId, "Mã đơn hàng không được null hoặc rỗng");
        validateRequiredValue(orderInfo, "Nội dung thanh toán không được null hoặc rỗng");
        validateRequiredValue(userIpAddress, "Địa chỉ IP người dùng không được null hoặc rỗng");
        validateRequiredValue(returnUrl, "Return URL không được null hoặc rỗng");

        if (amount <= 0) {
            throw new IllegalArgumentException("Số tiền thanh toán phải lớn hơn 0");
        }

        String transactionRef = orderId + "-" + UUID.randomUUID();
        String createDate = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMddHHmmss"));

        Map<String, String> params = new TreeMap<>();
        params.put("vnp_Version", VNP_VERSION);
        params.put("vnp_Command", VNP_COMMAND);
        params.put("vnp_TmnCode", tmnCode);
        params.put("vnp_Amount", String.valueOf(amount * 100));
        params.put("vnp_CurrCode", VNP_CURR_CODE);
        params.put("vnp_TxnRef", transactionRef);
        params.put("vnp_OrderInfo", orderInfo);
        params.put("vnp_OrderType", VNP_ORDER_TYPE);
        params.put("vnp_Locale", VNP_LOCALE);
        params.put("vnp_ReturnUrl", returnUrl);
        params.put("vnp_IpAddr", userIpAddress);
        params.put("vnp_CreateDate", createDate);

        String queryString = buildQueryString(params, true);
        String hashData = buildQueryString(params, false);
        String secureHash = hmacSha512(hashSecret, hashData);

        return vnpUrl + "?" + queryString + "&vnp_SecureHash=" + secureHash;
    }

    private static String loadRequiredEnv(String envName) {
        String value = System.getenv(envName);
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalStateException("Thiếu biến môi trường bắt buộc: " + envName);
        }
        return value.trim();
    }

    private static String loadOptionalEnv(String envName, String defaultValue) {
        String value = System.getenv(envName);
        if (value == null || value.trim().isEmpty()) {
            return defaultValue;
        }
        return value.trim();
    }

    private static String validateRequiredValue(String value, String errorMessage) {
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException(errorMessage);
        }
        return value.trim();
    }

    private static String buildQueryString(Map<String, String> params, boolean encodeValue) {
        StringBuilder builder = new StringBuilder();

        for (Map.Entry<String, String> entry : params.entrySet()) {
            if (builder.length() > 0) {
                builder.append('&');
            }

            builder.append(urlEncode(entry.getKey()));
            builder.append('=');

            if (encodeValue) {
                builder.append(urlEncode(entry.getValue()));
            } else {
                builder.append(entry.getValue());
            }
        }

        return builder.toString();
    }

    private static String urlEncode(String value) {
        try {
            return URLEncoder.encode(value, StandardCharsets.UTF_8.toString());
        } catch (UnsupportedEncodingException exception) {
            throw new IllegalStateException("Không hỗ trợ encoding UTF-8", exception);
        }
    }

    private static String hmacSha512(String key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA512");
            SecretKeySpec secretKeySpec = new SecretKeySpec(
                    key.getBytes(StandardCharsets.UTF_8),
                    "HmacSHA512"
            );
            mac.init(secretKeySpec);

            byte[] hashBytes = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            return bytesToHex(hashBytes);
        } catch (Exception exception) {
            throw new IllegalStateException("Không thể tạo chữ ký bảo mật VNPay", exception);
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder hexString = new StringBuilder();
        for (byte b : bytes) {
            String hex = Integer.toHexString(0xff & b);
            if (hex.length() == 1) {
                hexString.append('0');
            }
            hexString.append(hex);
        }
        return hexString.toString();
    }
}
```

---

## 3. Giải thích ngắn gọn

Prompt thô ban đầu không an toàn vì gửi trực tiếp `HASH_SECRET` thật cho AI công cộng. Đây là thông tin nhạy cảm, nếu bị lộ có thể khiến hệ thống thanh toán bị giả mạo chữ ký giao dịch.

Prompt tối ưu đã khắc phục bằng cách yêu cầu AI:

- Không hardcode khóa bí mật trong mã nguồn.
- Đọc secret từ biến môi trường `VNPAY_HASH_SECRET`.
- Kiểm tra biến môi trường trước khi hệ thống hoạt động.
- Ném `IllegalStateException` nếu thiếu secret để tránh chạy trong trạng thái không an toàn.
- Không log, không comment và không trả secret ra ngoài.

Cách làm này giúp mã nguồn an toàn hơn, dễ triển khai ở nhiều môi trường khác nhau như local, test, staging và production.
