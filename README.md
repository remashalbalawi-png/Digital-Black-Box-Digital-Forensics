# Digital Black Box

منصة DFIR مستقلة لحفظ الأحداث الأمنية والأدلة الرقمية خارج الأنظمة الأصلية، مع كشف العبث وربط الأحداث واكتشاف السلوك المشبوه وإعادة بناء تسلسل الحوادث والتحقيق فيها.

```text
Collect → Preserve → Verify → Correlate → Detect → Reconstruct → Investigate
```

## First-run presentation data

On a brand-new/empty database, `DBB_WINDOWS.bat` and `DBB_UBUNTU.sh` call `backend/bootstrap_system.py`, which creates a complete presentation dataset after schema/migrations and RBAC initialization.

Default administrator:

- Full name: `Administrator`
- Username: `admin` (override with `DBB_BOOTSTRAP_ADMIN_USERNAME`)
- Initial password: uniquely generated and displayed during first bootstrap; store securely.
- Role: `ADMIN`

The presentation seed includes:

- 2 managed endpoint devices: `FINANCE-PC-01` (Windows) and `SOC-SERVER-01` (Linux)
- 2 external log connectors: `HQ-SYSLOG` and `ERP-API`
- 4 linked log sources with their own integrity streams
- Balanced authentication, file, network, firewall and application security events
- Valid SHA-256 event/chain hashes in `event_integrity`
- A sensitive Finance asset and the default detection rules
- A correlated security incident created through the real detection engine
- A demo investigation case (`DBB-DEMO-0001`) with linked evidence, investigator notes and chain-of-custody records
- A learned demo behavior baseline

The seed is idempotent. It uses stable identifiers and does not duplicate the demo scenario on repeated launcher runs. If an existing installation already contains operational evidence and has never used the demo seed, sample data is skipped to avoid mixing presentation records with real evidence.

Set `DBB_SEED_DEMO_DATA=false` in `backend/.env` before first bootstrap if a clean production database with no sample records is required.


## التقنيات

- Backend: FastAPI + SQLAlchemy + Alembic
- Database: MySQL / MariaDB + utf8mb4
- Frontend: React + Vite
- Authentication: JWT + Argon2 + Account Lockout
- Authorization: RBAC
- Integrity: SHA-256 Event Hash + Previous/Chain Hash
- Detection: Correlation Rules + Risk Scoring + Baselines + Sensitive Assets
- Windows Agent: Windows Service + Offline Spool + DPAPI
- Languages: العربية RTL + English LTR
- Deployment: Windows وUbuntu
- Docker: غير مستخدم حاليًا

## التشغيل أصبح بملفين فقط

في جذر المشروع يوجد ملفان فقط للتشغيل/التهيئة:

```text
DBB_WINDOWS.bat   ← Windows
DBB_UBUNTU.sh     ← Ubuntu
```

الملف نفسه يعمل في حالتين:

### أول تشغيل على جهاز جديد

يقوم تلقائيًا بـ:

1. إنشاء Python virtual environment إذا كانت غير موجودة.
2. تثبيت Python dependencies عند الحاجة.
3. تثبيت Frontend packages عند الحاجة.
4. إنشاء `backend/.env` إذا لم يوجد، وتوليد JWT secret آمن.
5. إنشاء قاعدة البيانات الأساسية إذا لم تكن موجودة.
6. استيراد Base Schema والبيانات الافتراضية.
7. تطبيق Alembic migrations المطلوبة حتى آخر إصدار.
8. إنشاء/إصلاح الأدوار والصلاحيات وقواعد الاكتشاف الافتراضية.
9. إنشاء حساب المدير الافتراضي إذا لم يكن موجودًا.
10. بناء React frontend.
11. تشغيل FastAPI على المنفذ 8000.

### إذا كان المشروع مثبتًا مسبقًا

لا يحذف أي بيانات. يفحص ويصلح فقط ما ينقص:

- `.venv`
- Python dependencies
- `node_modules`
- `backend/.env`
- اتصال قاعدة البيانات
- أي Migration ناقصة فقط
- الأدوار والصلاحيات الافتراضية الناقصة
- Detection Rules الافتراضية
- حساب المدير الافتراضي إذا كان مفقودًا
- Frontend build

ولا يعيد تعيين كلمة مرور المدير إذا كان الحساب موجودًا مسبقًا.

## حساب المدير الافتراضي

يتم إنشاؤه فقط إذا لم يكن موجودًا:

```text
الاسم: Administrator
Username: admin
Password: generated at first bootstrap
Role: ADMIN
```

**يجب تغيير كلمة المرور بعد أول تسجيل دخول في بيئة حقيقية.**

## تشغيل Windows

شغّل:

```text
DBB_WINDOWS.bat
```

في أول تشغيل سيطلب بيانات MySQL إذا لم يوجد `backend/.env`.

بعد نجاح التشغيل:

```text
http://127.0.0.1:8000
http://127.0.0.1:8000/api/v1/health
http://127.0.0.1:8000/docs
```

## تشغيل Ubuntu

```bash
chmod +x DBB_UBUNTU.sh
./DBB_UBUNTU.sh
```

إذا كانت هذه أول مرة على Ubuntu محلي، يحاول السكربت تجهيز Python/Node.js/MySQL عند الحاجة. إذا كان MySQL يستخدم socket authentication، ينشئ مستخدم قاعدة بيانات مخصصًا للتطبيق تلقائيًا.

## قاعدة البيانات

القاعدة الأساسية:

```text
database/digital_black_box_mysql.sql
```

ملفات Alembic:

```text
backend/alembic/versions/
```

`backend/bootstrap_system.py` هو المساعد الداخلي المشترك بين Windows وUbuntu. لا يحتاج المستخدم لتشغيله يدويًا.

## Windows Agent

النسخة الحالية:

```text
collectors/windows/DigitalBlackBoxAgent.bat
Agent version: 1.4.5
```

يجمع بصورة منخفضة الضوضاء:

- FILE_CREATED / FILE_MODIFIED / FILE_RENAMED / FILE_DELETED
- FILE_OPENED فقط عند وجود إثبات مناسب من Windows Security
- USER_LOGON / USER_LOGON_FAILED / USER_LOGOFF / USER_UNLOCKED
- NETWORK_CONNECTED / NETWORK_DISCONNECTED / NETWORK_CHANGED / IP_CHANGED

## هيكل المشروع

```text
Digital_Black_Box/
├── DBB_WINDOWS.bat
├── DBB_UBUNTU.sh
├── backend/
│   ├── bootstrap_system.py
│   ├── app/
│   ├── alembic/
│   ├── tests/
│   └── requirements.txt
├── frontend/
│   ├── src/
│   ├── package.json
│   └── package-lock.json
├── collectors/
│   ├── windows/
│   ├── linux/
│   ├── syslog/
│   └── api/
├── database/
├── deploy/
└── docs/
```

`frontend/dist`, `frontend/node_modules`, `backend/.venv`, `backend/.env`, `__pycache__` وملفات cache ليست جزءًا من النسخة المصدرية؛ يتم إنشاؤها محليًا عند الحاجة.

## الوظائف الحالية

- Dashboard
- Users / Roles / Permissions
- Audit Log
- Devices / Connectors / Sources
- Security Events + filters + Timeline + details
- Integrity verification
- Investigation Cases + Notes + Chain of Custody
- Sensitive Assets
- Detection Rules
- Behavior Baselines
- Automatic Security Incidents
- Risk Score + Rule Hits + Incident Timeline
- Incident → Investigation Case
- Windows / Linux / SYSLOG / API collection

## الاختبارات

```bash
cd backend
python -m pytest -q
```

الحالة الحالية للنسخة المنظمة:

```text
Run the test suite locally; results depend on installed dependencies.
```

## ملفات لا تُحذف

- `database/digital_black_box_mysql.sql`
- `backend/alembic/`
- `backend/.env.example`
- `backend/requirements.txt`
- `frontend/package.json`
- `frontend/package-lock.json`
- `collectors/windows/DigitalBlackBoxAgent.bat`

## ملاحظة أمنية

لا ترفع `backend/.env` أو أي أسرار تشغيل إلى GitHub. ملف `.gitignore` يستبعدها بالفعل.

## Public demo registration / التسجيل التجريبي

The exported application includes automatic account activation and the restricted `SELF_REGISTERED` demo operator role. On a fresh isolated demo installation, set `DBB_ENABLE_PUBLIC_DEMO_REGISTRATION=true` in `backend/.env` and run the bootstrap launcher again. This provisions the role with its exact allowed permissions. Do not enable this option on a real forensic deployment: registered users share access to devices, evidence and investigation data. There is no tenant isolation. This flag controls bootstrap provisioning, not revocation of previously configured roles. For existing installations, disable registration separately and review existing roles when moving to production. Never use the demo seed with real evidence.

The source archive does not contain live database records, production credentials, installed dependencies or generated builds.
