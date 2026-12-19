# Correlation, Detection & Investigation

بعد حفظ الدليل والتحقق من سلامته، تعمل طبقة تحليل منفصلة:

```text
security_events (read-only evidence)
        ↓
Correlation Rules
        ↓
Risk Score
        ↓
Security Incident
        ↓
Incident Timeline
        ↓
Investigation Case
```

## Sensitive Assets

يمكن تعريف أصل حساس بواسطة:

- `PATH_PREFIX` لمجلد/مسار كامل.
- `FILENAME` لاسم ملف محدد.
- `GLOB` لنمط مثل `*.pem`.

يحصل النشاط على Risk contribution عند مطابقته للأصل.

## Detection Rules

القواعد الافتراضية تشمل منطقًا مثل:

- عدة محاولات دخول فاشلة.
- Failed logins ثم Successful login.
- Login من جهاز غير معتاد وفق Baseline.
- Login في ساعة غير معتادة.
- نشاط على أصل حساس.
- Login ثم نشاط حساس ضمن نافذة زمنية.
- تغير شبكة بعد نشاط حساس.

القواعد قابلة للتفعيل/التعطيل وتعديل Risk Score من الواجهة حسب الصلاحية.

## Behavior Baselines

تُبنى من النشاط التاريخي للمستخدمين مثل الأجهزة المعتادة وفترة ساعات الدخول. Baseline تحليل مساعد وليس دليلًا أصليًا.

## Security Incidents

عندما تحقق الأحداث شروط القواعد وتصل لحد الخطورة، ينشئ النظام Incident يحتوي:

- Incident Number
- Severity / Risk Score
- User / Host
- First Seen / Last Seen
- Linked Events
- Triggered Rules
- Timeline

## Investigation Cases

يمكن تحويل Incident إلى قضية أو ربطه بقضية موجودة. ربط الحدث لا يغير `security_events`.

القضية تدعم:

- Status / Priority
- Evidence Timeline
- Investigator Notes
- Chain of Custody
- Evidence Verification

## حدود النسخة الحالية

Agent 1.4.5 يرصد **حالة الشبكة** وليس كل اتصال خارجي أو حجم الـbytes. لذلك لا يتم ادعاء `Large Data Exfiltration` أو `Suspicious External IP` بدون Telemetry إضافية مثبتة.
