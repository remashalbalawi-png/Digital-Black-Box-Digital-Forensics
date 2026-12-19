# تقرير التنظيف النهائي

تم تنظيم النسخة النهائية بحيث يبقى في جذر المشروع ملفان تشغيل فقط:

```text
DBB_WINDOWS.bat
DBB_UBUNTU.sh
```

## ما تم حذفه

- ملفات التشغيل القديمة المتعددة:
  - `SETUP_WINDOWS.bat`
  - `START_WINDOWS.bat`
  - `CREATE_ADMIN_WINDOWS.bat`
  - `setup_ubuntu.sh`
  - `start_ubuntu.sh`
  - `create_admin_ubuntu.sh`
- `frontend/dist` لأنه Build مولد ويُعاد إنشاؤه تلقائيًا.
- `backend/.env` لأنه يحتوي إعدادات وأسرار محلية ويُنشأ تلقائيًا على كل جهاز.
- Python caches: `__pycache__`, `*.pyc`, `.pytest_cache`.
- وثائق تشغيل قديمة أصبحت غير مطابقة لطريقة التشغيل الجديدة.

## ما تم الإبقاء عليه عمدًا

- Alembic migrations: مطلوبة لترقية أي قاعدة قديمة إلى آخر Schema.
- `database/digital_black_box_mysql.sql`: مطلوب لأول تثبيت.
- RESET SQL scripts: أدوات صيانة/اختبار ولا تعمل تلقائيًا.
- `backend/create_admin.py`: أداة استرداد إدارية يدوية احتياطية.
- Agent ومصدره داخل `collectors/windows/`.
- Linux/SYSLOG/API collectors.
- Deployment templates وNginx/systemd documentation.

## منطق السكربتات الجديدة

### جهاز جديد

- ينشئ البيئة والمكتبات الناقصة.
- ينشئ `.env`.
- ينشئ قاعدة البيانات ويستورد Base Schema.
- يطبق Migrations إلى Head.
- يضمن Default Roles/Permissions/Detection Rules.
- ينشئ المدير `Remas` إذا كان غير موجود.
- يبني الواجهة ويشغل النظام.

### جهاز سبق تشغيل المشروع عليه

- يحافظ على كل البيانات.
- لا يعيد إنشاء قاعدة البيانات.
- يطبق فقط Migration ناقصة إن وجدت.
- يصلح Dependencies أو Default RBAC/Rules الناقصة.
- لا يعيد تعيين كلمة مرور المدير الموجود.
- يعيد Build للواجهة ثم يشغل النظام.
