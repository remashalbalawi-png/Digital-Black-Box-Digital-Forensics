# Windows Agent — الإصدار 1.4.5

الملف النهائي المستخدم على جهاز Windows:

```text
collectors/windows/DigitalBlackBoxAgent.bat
```

يمكن وضع ملف BAT في Desktop أو Downloads أو USB أو أي مجلد. بعد التثبيت تعمل الخدمة من:

```text
C:\Program Files\Digital Black Box Collector\DigitalBlackBoxCollector.exe
```

والإعدادات والـSpool في:

```text
C:\ProgramData\DigitalBlackBoxCollector\
```

## التثبيت والتحديث

- جهاز جديد: شغل BAT كمسؤول وأدخل Server URL + Enrollment Token.
- جهاز مرتبط: شغل نفس BAT كمسؤول واختر `Update agent`.
- التحديث يحافظ على Collector UUID وSource UUID وAPI Key وSecurity Record cursor.

## Balanced File Monitoring

لا يراقب Agent القرص `C:\` كاملًا.

يراقب مجلدات بيانات المستخدم الموجودة مثل:

- Desktop
- Documents
- Downloads
- Pictures
- Videos
- Music
- OneDrive
- Public Desktop / Documents

ويستبعد ضوضاء Windows وTemp/Cache وAppData والملفات المؤقتة المعروفة ونشاط Digital Black Box نفسه.

الأحداث:

- `FILE_CREATED`
- `FILE_MODIFIED` مع Debounce/Coalescing
- `FILE_RENAMED` مع old/new path
- `FILE_DELETED`
- `FILE_OPENED` فقط إذا أثبته Windows Security 4663 وكان الوصول مناسبًا

`FileSystemWatcher` دليل مساعد للمسار ولا يُستخدم لاختلاق المستخدم أو العملية.

## Authentication

يحتفظ فقط بالمصادقة البشرية التفاعلية ذات القيمة للتحقيق:

- `USER_LOGON`
- `USER_LOGON_FAILED`
- `USER_UNLOCKED`
- `USER_UNLOCK_FAILED`
- `REMOTE_USER_LOGON`
- `REMOTE_USER_LOGON_FAILED`
- `USER_LOGOFF`

يتم استبعاد حسابات النظام والخدمات والجلسات الشبكية الخلفية المزعجة. كما يتم دمج زوج UAC/Linked Token لـ4624 حتى لا يظهر Login واحد مرتين.

## Network State

لا يجمع كل Connection أو Packet.

عند التشغيل يأخذ Baseline بصمت، ثم يسجل فقط التغييرات الحقيقية:

- `NETWORK_CONNECTED`
- `NETWORK_DISCONNECTED`
- `NETWORK_CHANGED`
- `IP_CHANGED`

ويستبعد المحولات الافتراضية/الداخلية غير المهمة قدر الإمكان مثل VMware/VirtualBox/Hyper-V/Docker/WSL/Loopback/Tunnel.

## Reliability

- Offline durable spool قبل الإرسال.
- Sender واحد متسلسل لحماية ترتيب Integrity Stream.
- `FILE_MONITOR_OVERFLOW` عند عدم اليقين بدل إخفاء احتمال فقد حدث.
- DPAPI LocalMachine لحماية API key محليًا.
- Update لا يحذف أدلة الخادم.
