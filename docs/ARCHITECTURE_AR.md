# معمارية Digital Black Box الحالية

```text
Endpoint / External Sources
        │
        ├─ Windows Agent 1.4.5
        ├─ Linux Collector
        ├─ SYSLOG
        └─ API
        │
        v
Authenticated Ingestion
        │
        v
Raw Evidence Preservation
        │
        v
Normalization
        │
        v
SHA-256 + Sequence + Hash Chain
        │
        ├──────────────► Evidence Verification
        │
        v
Correlation & Detection
        │
        ├─ Sensitive Assets
        ├─ Detection Rules
        ├─ Behavior Baselines
        └─ Risk Scoring
        │
        v
Security Incidents
        │
        v
Investigation Cases + Timeline + Notes + Chain of Custody
```

## Web / API

```text
Browser
   │
   │ HTTPS في الإنتاج / HTTP محليًا
   v
Nginx (Production only)
   │
   v
FastAPI :8000 داخليًا
   ├── /              React production build
   ├── /api/v1/*      REST API
   └── /docs          Development API docs
   │
   v
MySQL / MariaDB
```

## مبدأ الأدلة

- `security_events` هو الدليل الأصلي المحفوظ.
- `event_integrity` يثبت التسلسل والبصمات.
- Correlation/Detection لا يغير الدليل؛ ينشئ روابط وتحليلات في جداول مستقلة.
- Investigation Cases تربط الأدلة بالقضية بدون نسخ أو تعديل الأصل.
