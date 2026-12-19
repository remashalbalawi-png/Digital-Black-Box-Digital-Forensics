# ربط جهاز Windows عندما يكون Digital Black Box على Hostinger VPS

نعم، الربط ممكن لأن Agent يبدأ الاتصال من الجهاز إلى الخادم؛ لا يحتاج فتح منفذ Incoming على جهاز الموظف.

## الشكل

```text
Windows Agent
    ↓ HTTPS 443
https://blackbox.example.com
    ↓ Nginx
127.0.0.1:8000 FastAPI
    ↓
MySQL
```

في ملف `DigitalBlackBoxAgent.bat` تكتب أثناء الربط:

```text
https://blackbox.example.com
```

بدل عنوان LAN مثل `http://192.168.x.x:8000`.

## على VPS

- FastAPI يبقى داخليًا على `127.0.0.1:8000`.
- Nginx يستقبل 443 HTTPS.
- MySQL لا يفتح للعامة.
- كل جهاز يستخدم Enrollment Token مرة واحدة ثم API Key مستقل مخزن محليًا باستخدام Windows DPAPI.
- لا تحتاج فتح 8000 للعالم.

## استخدامنا المقترح

- Hostinger VPS: Demo / Portfolio / CV باستخدام بيانات اختبار.
- المؤسسة الحقيقية: Digital Black Box داخلي داخل شبكة المؤسسة أو عبر VPN.

يمكن لجهاز اختبار فعلي الاتصال بالـVPS عبر HTTPS لإثبات أن النظام يعمل عن بعد، لكن لا ننقل بيانات مؤسسة حقيقية إلى Demo عام.
