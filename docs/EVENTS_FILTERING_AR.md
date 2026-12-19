# الأحداث الأمنية والتحقيق

صفحة **الأحداث الأمنية** تعرض الأدلة المحفوظة دون تعديلها.

## الفلترة الموحدة

يوجد قسم واحد للفلاتر يشمل:

- الجهاز
- مصدر السجلات
- درجة الخطورة
- التصنيف
- نوع الحدث
- المستخدم
- سلامة الدليل
- من / إلى
- البحث النصي
- انتقالات سريعة: Files / Authentication / Network / Collector Health

## طرق العرض

- جدول الأحداث
- Timeline زمني

عند فتح حدث تظهر نافذة تفاصيل مستقلة تحتوي على:

- Investigation facts
- Raw evidence
- Evidence provenance
- Integrity sequence/hashes
- Verify Evidence
- ربط الحدث بقضية تحقيق

أحداث Rename تعرض `old → new`، وأحداث Authentication/Network تستخدم الحقول الموحدة التي يجهزها Backend.

لا تقوم الفلاتر أو العرض بتعديل `raw_event` أو البصمات أو timestamps المحفوظة.
