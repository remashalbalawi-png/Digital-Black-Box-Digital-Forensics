# وكيل Linux — Digital Black Box

عند إضافة جهاز Linux من الواجهة، ينشئ الخادم Agent identity + Log Source + Integrity Stream + Enrollment Token تلقائيًا.

على Ubuntu/Linux انسخ مجلد `collectors` أو على الأقل ملفات `common.py` و`linux/` ثم شغّل:

```bash
sudo ./collectors/linux/install.sh
```

أول تشغيل يطلب:

- رابط Digital Black Box
- Enrollment Token صالح

بعد الربط ينشئ خدمة systemd باسم:

```text
digital-black-box-agent.service
```

تشغيل `install.sh` مرة أخرى يحدث الكود ويحافظ على UUID وAPI Key الحاليين.

الوكيل يجمع journald تدريجيًا باستخدام cursor، ويحفظ الأحداث مؤقتًا في SQLite إذا تعذر الوصول إلى الخادم، ويرسل heartbeat يتضمن hostname وIP الحالي وإصدار النظام والوكيل.
