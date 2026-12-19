# تنظيم المشروع

النسخة النظيفة تستخدم هذا التقسيم فقط:

- `backend/`: API, DB models, migrations, tests.
- `frontend/`: React source. `dist/` ملف مولد ولا يحفظ داخل النسخة النظيفة.
- `collectors/`: Windows/Linux/SYSLOG/API collectors.
- `database/`: Base schema وReset utilities فقط.
- `deploy/`: ملفات الإنتاج/Nginx/systemd.
- `docs/`: الوثائق الحالية فقط.

الملفات المؤقتة غير المحفوظة في النسخة النظيفة:

- `__pycache__`, `*.pyc`, `.pytest_cache`
- `frontend/dist`
- Patch/Stage apply reports القديمة
- phpMyAdmin test dumps
- Windows Agent versions القديمة
- launchers القديمة والمكررة

في النسخة المعدة للمشاركة/الاستضافة لا يتم تضمين `backend/.env`.
