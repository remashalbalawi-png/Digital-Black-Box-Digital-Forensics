# الأجهزة وموصلات السجلات ومصادر السجلات

تستخدم المنصة ثلاثة مفاهيم منفصلة حتى يبقى مسار الدليل واضحًا:

## 1. الأجهزة Devices

الجهاز هو Windows أو Linux تتم مراقبته بواسطة وكيل مثبت عليه. عند الضغط على **إضافة جهاز** ينشئ الخادم تلقائيًا:

```text
Device Agent identity
+ Log Source
+ Integrity Stream
+ Enrollment Token
```

لا تضف مصدر Windows/Linux مرة ثانية يدويًا. بعد الربط يرسل الوكيل تلقائيًا Hostname وIP الحالي وإصدار النظام وإصدار الوكيل.

## 2. موصلات السجلات Log Connectors

موصل السجلات هو الجسر الذي ينقل سجلات **مصادر خارجية** إلى Digital Black Box. الأنواع اليدوية هي فقط:

- `SYSLOG` — للجدران النارية والموجهات والمبدلات والأجهزة التي ترسل Syslog.
- `API` — للتطبيقات والخدمات التي تستطيع إرسال الأحداث عبر HTTPS API.
- `CUSTOM` — لتكامل مخصص يحتاج Adapter خاصًا.

Windows وLinux لا يظهران كموصلات يضيفها المستخدم؛ وكيل الجهاز ينشأ تلقائيًا من تبويب الأجهزة.

## 3. مصادر السجلات Log Sources

مصدر السجل هو النظام الذي **أنشأ الحدث فعليًا**. الأنواع الخارجية المدعومة في نموذج الإضافة:

- `FIREWALL`
- `DATABASE`
- `APPLICATION`
- `AUTHENTICATION`
- `NETWORK`
- `CLOUD`
- `OTHER`

مصادر `WINDOWS` و`LINUX` تظهر في القائمة أيضًا، لكنها تنشأ تلقائيًا مع الجهاز.

## أمثلة

### جهاز Windows

```text
FINANCE-PC-01
    ↓ Windows Agent
FINANCE-PC-01-WINDOWS (Source)
    ↓
Integrity Stream
    ↓
Digital Black Box
```

### جدار ناري

```text
FORTIGATE-HQ (FIREWALL Source)
    ↓ Syslog
HQ-SYSLOG (Log Connector)
    ↓
Digital Black Box
```

### تطبيق أعمال

```text
ERP-PRODUCTION (APPLICATION Source)
    ↓ HTTPS API
ERP-API (Log Connector)
    ↓
Digital Black Box
```

## قاعدة مختصرة

```text
Device = الجهاز الذي نراقبه
Log Connector = كيف انتقلت السجلات الخارجية؟
Log Source = من أنشأ الحدث؟
```

لا تستخدم أسماء عامة مثل `Connector1` أو `Source1`. استخدم أسماء تدل على الموقع أو الوظيفة مثل `HQ-SYSLOG`, `ERP-API`, `FORTIGATE-HQ`, `FINANCE-PC-01`.
