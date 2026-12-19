# Windows Collector

الملف الذي يوزع على أجهزة Windows هو:

```text
DigitalBlackBoxAgent.bat
```

الإصدار الحالي: **1.4.5**.

يحتوي BAT على Source C# مضمّن، ويقوم وقت التثبيت/التحديث بتجميعه إلى `DigitalBlackBoxCollector.exe` ثم تثبيته كخدمة Windows.

للتطوير فقط توجد نسخة المصدر المقروءة في:

```text
service/DigitalBlackBoxCollectorService.cs
```

يجب أن يبقى الـpayload المضمّن داخل BAT مطابقًا لهذا المصدر.

راجع `docs/WINDOWS_AGENT_AR.md` و`docs/CONNECT_WINDOWS_AR.md` من جذر المشروع.
