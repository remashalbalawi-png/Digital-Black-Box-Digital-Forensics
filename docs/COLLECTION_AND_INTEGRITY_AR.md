# جمع الأحداث وسلامة الأدلة

## التدفق العام

```text
Device Agent أو External Log Source
            ↓
Authenticated transport
            ↓
POST /api/v1/ingest/events
            ↓
Raw Event Preservation
            ↓
Normalization
            ↓
Canonical Representation
            ↓
SHA-256 Event Hash
            ↓
Sequence + Hash Chain
            ↓
Atomic Database Transaction
```

## أجهزة Windows وLinux

من تبويب **الأجهزة** أضف الجهاز مرة واحدة. النظام ينشئ الوكيل المنطقي والمصدر ومسار سلامة الأدلة ورمز Enrollment تلقائيًا.

- Windows: استخدم `collectors/windows/DigitalBlackBoxAgent.bat` (الإصدار الحالي 1.4.5) كمسؤول. الجهاز الجديد يطلب Server URL + Enrollment Token، والجهاز المرتبط سابقًا يستخدم Update مع المحافظة على بيانات الربط. الجمع الحالي منخفض الضوضاء للملفات + المصادقة البشرية + تغيرات حالة الشبكة.
- Linux: استخدم `collectors/linux/install.sh`. أول تشغيل يطلب Server URL + Enrollment Token ثم يثبت خدمة systemd.

لا تدخل IP أو Hostname أو Agent Version يدويًا؛ الوكيل يحدثها عبر Heartbeat.

## موصل SYSLOG

1. من تبويب **موصلات السجلات** أنشئ موصلًا من النوع `SYSLOG`.
2. احفظ `Collector UUID` و`API Key` المعروضين عند الإنشاء.
3. من تبويب **مصادر السجلات** أضف المصدر الخارجي واربطه بهذا الموصل. أدخل IP الحقيقي للمصدر متى أمكن.
4. جهز `collectors/syslog/config.json` من المثال وشغّل `syslog_receiver.py`.

المستقبل يطابق عنوان IP المرسل مع مصدر فعال مرتبط بالموصل. إذا لم يجد تطابقًا لا ينسب الحدث عشوائيًا إلى مصدر آخر.

## موصل API

1. أنشئ موصلًا من النوع `API`.
2. أضف مصدرًا خارجيًا واربطه بالموصل.
3. جهز `collectors/api/config.json` من المثال باستخدام UUID الموصل والمفتاح وUUID المصدر.
4. يمكن اختبار المسار بواسطة:

```bash
python collectors/api/send_event.py --config collectors/api/config.json
```

الخادم يتحقق أن المصدر مرتبط بالموصل المصادق عليه قبل قبول الحدث.

## Offline Buffer

عند انقطاع الخادم، تحتفظ الأدوات المدعومة بالأحداث محليًا ثم تعيد الإرسال بعد عودة الاتصال. يستخدم كل حدث `event_uuid` ثابتًا لتجنب التكرار عند Retry.

وكيل Windows يستخدم Spool محليًا تحت `C:\ProgramData\DigitalBlackBoxCollector`. وكيل Linux وموصلات Python تستخدم Buffer محليًا في مجلد `state`.

## Heartbeat

Heartbeat يحدّث حالة الاتصال وبيانات الجهاز التشغيلية مثل Hostname وIP الحالي وإصدار النظام والوكيل. IP هو Metadata وليس هوية الجهاز.

## Integrity Stream

كل Log Source له سلسلة مستقلة. لكل حدث:

```text
event_hash = SHA-256(canonical_event)
chain_hash = SHA-256(sequence + event_hash + previous_hash)
```

حالات التحقق:

- `COMPLETE`: التاريخ يبدأ من Genesis وكل السلسلة المتاحة سليمة.
- `PARTIAL`: بداية التاريخ غير متوفرة، لكن الجزء الموجود متسق داخليًا.
- `BROKEN`: يوجد mismatch حقيقي داخل البيانات المتاحة.

لا تعيد ترقيم أو إعادة Hash للأحداث القديمة لإخفاء نقص التاريخ، ولا تقبل المنصة أحداثًا جديدة على Stream حالته `BROKEN`.

> التوقيع الرقمي للـCheckpoints والـExternal Anchoring/WORM جزء من التقوية الأمنية اللاحقة؛ Hash Chain وحده لا يحمي من مهاجم يسيطر على خادم الأدلة بالكامل ويعيد حساب السلسلة.
