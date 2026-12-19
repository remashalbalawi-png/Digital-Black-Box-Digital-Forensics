# ربط جهاز Windows بمنصة Digital Black Box

استخدم على جهاز الموظف ملفًا واحدًا فقط:

```text
collectors/windows/DigitalBlackBoxAgent.bat
```

## جهاز جديد

1. في المنصة افتح **جمع السجلات → الأجهزة**.
2. أنشئ جهاز Windows.
3. أنشئ/اعرض Enrollment Token.
4. انقل `DigitalBlackBoxAgent.bat` للجهاز المطلوب.
5. شغله **Run as administrator**.
6. أدخل Server URL وEnrollment Token.
7. بعد النجاح يظهر الجهاز وHeartbeat والمصدر تلقائيًا في المنصة.

لا تنشئ Windows Log Source يدويًا؛ الجهاز ينشئ Collector + Source + Integrity Stream أثناء الربط.

## جهاز مرتبط سابقًا

شغل نفس BAT واختر:

```text
[1] Update agent
```

لا تستخدم Re-link إلا إذا كنت تريد استبدال هوية الربط المحلية فعلًا.

## فحص الحالة

من قائمة BAT اختر `Check status` أو افحص:

```text
C:\ProgramData\DigitalBlackBoxCollector\collector.log
```

النسخة المعتمدة الحالية هي `1.4.5`.

لشرح نطاق الجمع راجع `docs/WINDOWS_AGENT_AR.md`.
