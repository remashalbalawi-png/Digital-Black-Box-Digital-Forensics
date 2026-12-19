# قاعدة بيانات Digital Black Box

## تثبيت جديد

استخدم `digital_black_box_mysql.sql` لإنشاء الـSchema الأساسي، ثم شغّل جميع migrations:

```bash
cd backend
python -m alembic upgrade head
```

Alembic هو المسار المعتمد لأي تحديث Schema لاحق.

## تنظيف بيانات الاختبار

- `RESET_EVENT_TELEMETRY_KEEP_INTEGRATIONS.sql`: يحذف الأحداث وسلاسل الاختبار مع إبقاء الأجهزة والموصلات والمصادر.
- `RESET_DATABASE_KEEP_ADMIN.sql`: تنظيف أوسع مع إبقاء ADMIN والأدوار والصلاحيات الأساسية.

أوقف Collectors وخذ Backup قبل أي RESET.

لا تعتمد على phpMyAdmin dumps قديمة كمرجع للمخطط؛ الـBase schema + Alembic هما المرجع.
