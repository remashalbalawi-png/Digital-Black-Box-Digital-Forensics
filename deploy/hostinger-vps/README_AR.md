# نشر Digital Black Box على Hostinger VPS

هذه الملفات مصممة لـ VPS يعمل بنظام Ubuntu/Linux. نفس كود Windows يستخدم بدون إعادة برمجة.

## البنية الإنتاجية

```text
Internet / HTTPS 443
        |
      Nginx
        |
  127.0.0.1:8000
        |
 FastAPI + React build
        |
       MySQL
```

المستخدم يرى دومينًا واحدًا فقط، مثل:

`https://blackbox.example.com`

ولا يظهر له المنفذ 8000.

## التحضير المختصر

1. ارفع المشروع إلى مسار مثل `/srv/digital-black-box`.
2. أنشئ مستخدم Linux مخصصًا للتطبيق مثل `dbb` بدل تشغيل الخدمة بحساب root.
3. شغل `./setup_ubuntu.sh`.
4. انسخ `backend/.env.production.example` إلى `backend/.env` واضبط بيانات MySQL وJWT.
5. شغل `npm run build` داخل `frontend` مرة بعد كل تحديث للواجهة.
6. عدل المسارات والدومين في ملفات `digital-black-box.service.example` و`nginx.conf.example`.
7. ضع ملف systemd في `/etc/systemd/system/digital-black-box.service` ثم فعّل الخدمة.
8. ضع إعداد Nginx في `/etc/nginx/sites-available/` واربطه بـ `sites-enabled`.
9. فعّل HTTPS بشهادة TLS صالحة للدومين.

## أوامر systemd المعتادة

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now digital-black-box
sudo systemctl status digital-black-box
```

## ملاحظات أمنية

- لا ترفع `backend/.env` إلى Git أو ترسله ضمن ملفات عامة.
- استخدم MySQL user مخصصًا للتطبيق بدل root.
- اسمح بالوصول إلى MySQL من localhost فقط إذا كانت القاعدة على نفس الـVPS.
- اجعل FastAPI يستمع على `127.0.0.1:8000` خلف Nginx، وليس مباشرة للإنترنت.
- افتح للعامة فقط 80/443، ثم وجّه 80 إلى HTTPS.

## ربط Collectors خارج الـVPS

بعد تفعيل HTTPS، ضع في ملفات إعداد الـCollectors:

```json
{
  "server_url": "https://blackbox.example.com"
}
```

لا تحتاج فتح المنفذ 8000 للإنترنت. جميع طلبات:

- `/api/v1/ingest/events`
- `/api/v1/ingest/heartbeat`

تمر عبر HTTPS 443 ثم Nginx إلى FastAPI داخليًا.

كل Collector يستخدم `Collector UUID + API Key` مستقلًا. عند تدوير المفتاح من لوحة التحكم يتوقف المفتاح القديم فورًا.
