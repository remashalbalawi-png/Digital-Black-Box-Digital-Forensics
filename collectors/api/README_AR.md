# موصل API — Digital Black Box

استخدم هذا المسار للتطبيقات والخدمات التي تستطيع إرسال أحداث JSON إلى المنصة.

1. أنشئ **موصل سجلات** من النوع `API` واحفظ `Collector UUID` و`API Key` عند ظهورهما.
2. أضف **مصدر سجلات خارجي** مثل `ERP-PRODUCTION` واربطه بالموصل.
3. انسخ `config.example.json` إلى `config.json` وضع Server URL وCollector UUID وAPI Key وSource UUID.
4. لا تضع `config.json` الحقيقي أو API Key في Git أو ZIP مشترك.
5. للاختبار:

```bash
python collectors/api/send_event.py --config collectors/api/config.json
```

الخادم يرفض أي حدث إذا كان Source UUID غير مرتبط بالموصل المصادق عليه. الأداة تستخدم Offline Buffer عند تعذر الوصول للخادم.
