using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Xml;

namespace DigitalBlackBoxCollector
{
    public sealed class CollectorConfig
    {
        public string ServerUrl { get; set; }
        public string CollectorUuid { get; set; }
        public string SourceUuid { get; set; }
        public string ApiKeyProtected { get; set; }
        public long LastRecordId { get; set; }
        public int PollSeconds { get; set; }
        public int MaxEventsPerPoll { get; set; }
        public int MaxSpoolEvents { get; set; }
    }

    public static class ConfigStore
    {
        public static readonly string Root = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "DigitalBlackBoxCollector");
        public static readonly string ConfigPath = Path.Combine(Root, "collector.json");
        public static readonly string LogPath = Path.Combine(Root, "collector.log");
        public static readonly string SpoolPath = Path.Combine(Root, "spool");
        public static readonly string RejectedPath = Path.Combine(Root, "rejected");
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
        private static readonly object Sync = new object();

        public static CollectorConfig Load()
        {
            if (!File.Exists(ConfigPath)) throw new InvalidOperationException("Collector is not enrolled.");
            CollectorConfig cfg = Json.Deserialize<CollectorConfig>(File.ReadAllText(ConfigPath, Encoding.UTF8));
            if (cfg.PollSeconds <= 0) cfg.PollSeconds = 15;
            if (cfg.MaxEventsPerPoll <= 0) cfg.MaxEventsPerPoll = 250;
            if (cfg.MaxSpoolEvents <= 0) cfg.MaxSpoolEvents = 100000;
            return cfg;
        }

        public static void Save(CollectorConfig config)
        {
            Directory.CreateDirectory(Root);
            lock (Sync)
            {
                string temp = ConfigPath + ".tmp";
                File.WriteAllText(temp, Json.Serialize(config), Encoding.UTF8);
                if (File.Exists(ConfigPath)) File.Delete(ConfigPath);
                File.Move(temp, ConfigPath);
            }
        }

        public static string Protect(string value)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(value);
            byte[] protectedBytes = ProtectedData.Protect(bytes, null, DataProtectionScope.LocalMachine);
            return Convert.ToBase64String(protectedBytes);
        }

        public static string Unprotect(string value)
        {
            byte[] bytes = Convert.FromBase64String(value);
            byte[] plain = ProtectedData.Unprotect(bytes, null, DataProtectionScope.LocalMachine);
            return Encoding.UTF8.GetString(plain);
        }

        public static void Log(string message)
        {
            try
            {
                Directory.CreateDirectory(Root);
                lock (Sync)
                {
                    File.AppendAllText(LogPath, DateTime.UtcNow.ToString("o") + " " + message + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch { }
        }
    }

    public sealed class HttpStatusException : Exception
    {
        public int StatusCode { get; private set; }
        public string ResponseBody { get; private set; }

        public HttpStatusException(int statusCode, string responseBody)
            : base("HTTP " + statusCode + ": " + responseBody)
        {
            StatusCode = statusCode;
            ResponseBody = responseBody;
        }
    }

    public static class ApiClient
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();

        public static Dictionary<string, object> Post(string url, object payload, Dictionary<string, string> headers)
        {
            byte[] body = Encoding.UTF8.GetBytes(Json.Serialize(payload));
            HttpWebRequest request = (HttpWebRequest)WebRequest.Create(url);
            request.Method = "POST";
            request.ContentType = "application/json; charset=utf-8";
            request.Accept = "application/json";
            request.Timeout = 15000;
            request.ReadWriteTimeout = 15000;
            request.KeepAlive = true;
            if (headers != null)
            {
                foreach (KeyValuePair<string, string> item in headers)
                    request.Headers[item.Key] = item.Value;
            }

            try
            {
                using (Stream stream = request.GetRequestStream())
                    stream.Write(body, 0, body.Length);
                using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
                using (StreamReader reader = new StreamReader(response.GetResponseStream(), Encoding.UTF8))
                {
                    string text = reader.ReadToEnd();
                    return String.IsNullOrWhiteSpace(text)
                        ? new Dictionary<string, object>()
                        : Json.Deserialize<Dictionary<string, object>>(text);
                }
            }
            catch (WebException ex)
            {
                HttpWebResponse response = ex.Response as HttpWebResponse;
                if (response != null)
                {
                    string responseBody = "";
                    try
                    {
                        using (Stream responseStream = response.GetResponseStream())
                        using (StreamReader reader = new StreamReader(responseStream, Encoding.UTF8))
                            responseBody = reader.ReadToEnd();
                    }
                    catch { }
                    throw new HttpStatusException((int)response.StatusCode, responseBody);
                }
                throw;
            }
        }
    }

    public static class NetworkIdentity
    {
        public static string LocalIPv4()
        {
            try
            {
                foreach (IPAddress address in Dns.GetHostAddresses(Dns.GetHostName()))
                {
                    if (address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(address))
                        return address.ToString();
                }
            }
            catch { }
            return null;
        }
    }

    public static class WindowsEventState
    {
        public static long LatestSecurityRecordId()
        {
            try
            {
                EventLogQuery query = new EventLogQuery("Security", PathType.LogName) { ReverseDirection = true };
                using (EventLogReader reader = new EventLogReader(query))
                using (EventRecord record = reader.ReadEvent())
                {
                    if (record != null && record.RecordId.HasValue) return record.RecordId.Value;
                }
            }
            catch (Exception ex)
            {
                ConfigStore.Log("Latest Security RecordId warning: " + ex.Message);
            }
            return 0;
        }
    }

    public static class Enrollment
    {
        public const string AgentVersion = "1.4.5";

        public static void Run(string serverUrl, string token)
        {
            serverUrl = serverUrl.Trim().TrimEnd('/');
            Dictionary<string, object> payload = new Dictionary<string, object>
            {
                { "enrollment_token", token.Trim() },
                { "hostname", Environment.MachineName },
                { "ip_address", NetworkIdentity.LocalIPv4() },
                { "operating_system", Environment.OSVersion.VersionString },
                { "version", AgentVersion }
            };
            Dictionary<string, object> result = ApiClient.Post(serverUrl + "/api/v1/ingest/enroll", payload, null);
            CollectorConfig cfg = new CollectorConfig
            {
                ServerUrl = serverUrl,
                CollectorUuid = Convert.ToString(result["collector_uuid"]),
                SourceUuid = Convert.ToString(result["source_uuid"]),
                ApiKeyProtected = ConfigStore.Protect(Convert.ToString(result["api_key"])),
                // New installations preserve evidence from the point of enrollment forward.
                // Updates keep the existing cursor because the config file is not replaced.
                LastRecordId = WindowsEventState.LatestSecurityRecordId(),
                PollSeconds = 15,
                MaxEventsPerPoll = 250,
                MaxSpoolEvents = 100000
            };
            ConfigStore.Save(cfg);
            Console.WriteLine("Enrollment completed for " + Convert.ToString(result["collector_name"]));
        }
    }

    public static class EvidenceSpool
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
        private static readonly object Sync = new object();

        public static int Count()
        {
            try
            {
                Directory.CreateDirectory(ConfigStore.SpoolPath);
                return Directory.GetFiles(ConfigStore.SpoolPath, "*.json").Length;
            }
            catch { return 0; }
        }

        public static void Enqueue(Dictionary<string, object> payload, int maxEvents)
        {
            lock (Sync)
            {
                Directory.CreateDirectory(ConfigStore.SpoolPath);
                int current = Directory.GetFiles(ConfigStore.SpoolPath, "*.json").Length;
                if (current >= maxEvents)
                    throw new InvalidOperationException("Offline evidence spool reached its configured limit. Collection cursor was not advanced.");

                string name = DateTime.UtcNow.Ticks.ToString("D20") + "-" + Guid.NewGuid().ToString("N") + ".json";
                string target = Path.Combine(ConfigStore.SpoolPath, name);
                string temp = target + ".tmp";
                File.WriteAllText(temp, Json.Serialize(payload), Encoding.UTF8);
                File.Move(temp, target);
            }
        }

        public static void PreserveRejected(Dictionary<string, object> payload, string reason)
        {
            try
            {
                lock (Sync)
                {
                    Directory.CreateDirectory(ConfigStore.RejectedPath);
                    Dictionary<string, object> wrapper = new Dictionary<string, object>
                    {
                        { "reason", reason },
                        { "preserved_at", DateTime.UtcNow.ToString("o") },
                        { "payload", payload }
                    };
                    string name = DateTime.UtcNow.Ticks.ToString("D20") + "-" + Guid.NewGuid().ToString("N") + ".json";
                    File.WriteAllText(Path.Combine(ConfigStore.RejectedPath, name), Json.Serialize(wrapper), Encoding.UTF8);
                }
            }
            catch (Exception ex)
            {
                ConfigStore.Log("Rejected evidence preservation failed: " + ex.Message);
                throw;
            }
        }

        public static int Flush(CollectorConfig cfg, int maxItems)
        {
            Directory.CreateDirectory(ConfigStore.SpoolPath);
            string[] files = Directory.GetFiles(ConfigStore.SpoolPath, "*.json")
                .OrderBy(delegate(string path) { return path; })
                .Take(maxItems)
                .ToArray();
            int sent = 0;
            foreach (string file in files)
            {
                Dictionary<string, object> payload;
                try
                {
                    payload = Json.Deserialize<Dictionary<string, object>>(File.ReadAllText(file, Encoding.UTF8));
                }
                catch (Exception ex)
                {
                    ConfigStore.Log("Corrupt spool file preserved for review: " + file + " - " + ex.Message);
                    MoveToRejected(file, "CORRUPT_SPOOL_FILE");
                    continue;
                }

                try
                {
                    ApiClient.Post(cfg.ServerUrl + "/api/v1/ingest/events", payload, Headers(cfg));
                    File.Delete(file);
                    sent++;
                }
                catch (HttpStatusException ex)
                {
                    if (IsTransientStatus(ex.StatusCode) || IsRetryableConflict(ex))
                    {
                        ConfigStore.Log("Server asked for a retry of queued evidence: HTTP " + ex.StatusCode);
                        break;
                    }
                    ConfigStore.Log("Server permanently rejected spooled event with HTTP " + ex.StatusCode + "; preserving for review.");
                    MoveToRejected(file, "HTTP_" + ex.StatusCode);
                }
                catch (WebException)
                {
                    break;
                }
                catch (IOException)
                {
                    break;
                }
            }
            return sent;
        }

        private static void MoveToRejected(string file, string reason)
        {
            Directory.CreateDirectory(ConfigStore.RejectedPath);
            string name = Path.GetFileNameWithoutExtension(file) + "-" + reason + ".json";
            string target = Path.Combine(ConfigStore.RejectedPath, name);
            if (File.Exists(target)) target = Path.Combine(ConfigStore.RejectedPath, Guid.NewGuid().ToString("N") + ".json");
            File.Move(file, target);
        }

        public static bool QueueForDelivery(CollectorConfig cfg, Dictionary<string, object> payload)
        {
            // Evidence is written to the local spool first. Only the single worker
            // thread flushes that spool to the server, so FileSystemWatcher callbacks
            // can never race each other for the same integrity stream sequence.
            try
            {
                Enqueue(payload, cfg.MaxSpoolEvents);
                return true;
            }
            catch (Exception ex)
            {
                ConfigStore.Log("Evidence queue warning: " + ex.Message);
                return false;
            }
        }

        public static Dictionary<string, string> Headers(CollectorConfig cfg)
        {
            return new Dictionary<string, string>
            {
                { "X-Collector-UUID", cfg.CollectorUuid },
                { "X-Collector-Key", ConfigStore.Unprotect(cfg.ApiKeyProtected) }
            };
        }

        private static bool IsTransientStatus(int statusCode)
        {
            return statusCode >= 500 || statusCode == 408 || statusCode == 429;
        }

        private static bool IsRetryableConflict(HttpStatusException ex)
        {
            if (ex == null || ex.StatusCode != 409) return false;
            return !String.IsNullOrWhiteSpace(ex.ResponseBody)
                && ex.ResponseBody.IndexOf("INGEST_CONFLICT", StringComparison.OrdinalIgnoreCase) >= 0;
        }
    }

    public sealed class WindowsCollectorService : ServiceBase
    {
        private Thread _worker;
        private volatile bool _stopping;
        private readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
        private readonly List<string> _monitoredRoots = new List<string>();
        private readonly object _fileEventSync = new object();
        private readonly Dictionary<string, PendingFileChange> _pendingFileEvents =
            new Dictionary<string, PendingFileChange>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, KnownFileSystemItem> _knownItems =
            new Dictionary<string, KnownFileSystemItem>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _recentAuditedOpens =
            new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _lastOverflowByRoot =
            new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _recentAuthEvents =
            new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, NetworkAdapterSnapshot> _networkState =
            new Dictionary<string, NetworkAdapterSnapshot>(StringComparer.OrdinalIgnoreCase);
        private readonly object _networkSync = new object();
        private bool _networkBaselineReady;
        private Timer _fileDebounceTimer;
        private DateTime _lastHeartbeatUtc = DateTime.MinValue;
        private const int MaxKnownItems = 200000;

        private sealed class PendingFileChange
        {
            public string EventType;
            public string Action;
            public string FullPath;
            public string OldPath;
            public string ItemKind;
            public DateTime FirstSeenUtc;
            public DateTime LastSeenUtc;
            public bool WasKnownBefore;
        }

        private sealed class KnownFileSystemItem
        {
            public string Kind;
            public DateTime LastSeenUtc;
        }

        private sealed class NetworkAdapterSnapshot
        {
            public string Id;
            public string Name;
            public string Description;
            public string InterfaceType;
            public string IPv4;
            public string Gateway;
            public string MacAddress;
            public string Ssid;
        }

        private static readonly int[] SecurityEventIds = new int[]
        {
            // Authentication: only interactive human sign-in/out activity is preserved.
            4624, 4625, 4634, 4647,

            // File-open proof only. Non-qualifying 4663 records are discarded.
            4663
        };

        public WindowsCollectorService()
        {
            ServiceName = "DigitalBlackBoxCollector";
            CanStop = true;
            AutoLog = true;
        }

        protected override void OnStart(string[] args)
        {
            _stopping = false;
            try
            {
                StartFileWatchers();
                _fileDebounceTimer = new Timer(FlushPendingFileEvents, null, 500, 500);
            }
            catch (Exception ex) { ConfigStore.Log("File watcher startup warning: " + ex.Message); }
            _worker = new Thread(WorkLoop) { IsBackground = true, Name = "DBBCollectorWorker" };
            _worker.Start();
            ConfigStore.Log("Service started version " + Enrollment.AgentVersion);
        }

        protected override void OnStop()
        {
            _stopping = true;
            if (_fileDebounceTimer != null)
            {
                try { _fileDebounceTimer.Dispose(); } catch { }
                _fileDebounceTimer = null;
            }
            FlushPendingFileEvents(null);
            StopFileWatchers();
            if (_worker != null && _worker.IsAlive) _worker.Join(10000);
            ConfigStore.Log("Service stopped");
        }

        public void RunConsole()
        {
            _stopping = false;
            Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e)
            {
                e.Cancel = true;
                _stopping = true;
            };
            try
            {
                StartFileWatchers();
                _fileDebounceTimer = new Timer(FlushPendingFileEvents, null, 500, 500);
                WorkLoop();
            }
            finally
            {
                if (_fileDebounceTimer != null)
                {
                    try { _fileDebounceTimer.Dispose(); } catch { }
                    _fileDebounceTimer = null;
                }
                FlushPendingFileEvents(null);
                StopFileWatchers();
            }
        }

        private void WorkLoop()
        {
            while (!_stopping)
            {
                try
                {
                    CollectorConfig cfg = ConfigStore.Load();
                    EvidenceSpool.Flush(cfg, 1000);
                    DetectSecurityLogReset(cfg);
                    int sent = CollectSecurityEvents(cfg, cfg.MaxEventsPerPoll);
                    CheckNetworkState(cfg);
                    EvidenceSpool.Flush(cfg, 1000);
                    if ((DateTime.UtcNow - _lastHeartbeatUtc).TotalSeconds >= 60)
                    {
                        SendHeartbeat(cfg, sent);
                        _lastHeartbeatUtc = DateTime.UtcNow;
                    }
                    SleepInterruptible(Math.Max(5, cfg.PollSeconds));
                }
                catch (Exception ex)
                {
                    ConfigStore.Log("ERROR " + ex.GetType().Name + ": " + ex.Message);
                    SleepInterruptible(15);
                }
            }
        }

        private void DetectSecurityLogReset(CollectorConfig cfg)
        {
            if (cfg.LastRecordId <= 0) return;
            long latest = WindowsEventState.LatestSecurityRecordId();
            if (latest > 0 && latest < cfg.LastRecordId)
            {
                string message = "Windows Security log record sequence moved backwards. Previous cursor=" + cfg.LastRecordId + ", current latest=" + latest;
                SendOperationalEvent(cfg, "WINDOWS_SECURITY_LOG_RESET_DETECTED", message, "HIGH");
                cfg.LastRecordId = 0;
                ConfigStore.Save(cfg);
            }
        }

        private void SleepInterruptible(int seconds)
        {
            for (int i = 0; i < seconds * 2 && !_stopping; i++) Thread.Sleep(500);
        }

        private int CollectSecurityEvents(CollectorConfig cfg, int maxEvents)
        {
            string[] clauses = SecurityEventIds.Select(delegate(int id) { return "EventID=" + id; }).ToArray();
            string xpath = "*[System[(" + String.Join(" or ", clauses) + ") and EventRecordID > " + cfg.LastRecordId + "]]";
            EventLogQuery query = new EventLogQuery("Security", PathType.LogName, xpath) { ReverseDirection = false };
            int preserved = 0;
            using (EventLogReader reader = new EventLogReader(query))
            {
                EventRecord record;
                while (preserved < maxEvents && (record = reader.ReadEvent()) != null)
                {
                    using (record)
                    {
                        if (!record.RecordId.HasValue) continue;
                        long recordId = record.RecordId.Value;
                        if (recordId <= cfg.LastRecordId) continue;
                        if (!SendRecord(cfg, record)) break;
                        cfg.LastRecordId = recordId;
                        ConfigStore.Save(cfg);
                        preserved++;
                    }
                }
            }
            return preserved;
        }

        private bool SendRecord(CollectorConfig cfg, EventRecord record)
        {
            string xml = record.ToXml();
            Dictionary<string, string> fields = ExtractEventData(xml);

            // 4663 is intentionally handled as a special forensic proof source.
            // Non-qualifying 4663 records are skipped instead of being forwarded as
            // generic Windows events, otherwise Object Access auditing can become noisy.
            if (record.Id == 4663)
            {
                TryQueueAuditedFileOpen(cfg, record, fields, xml);
                return true;
            }

            string eventType;
            string category;
            string severity;
            string action;
            if (!TryClassifySecurityEvent(record.Id, fields, out eventType, out category, out severity, out action))
                return true;

            if ((record.Id == 4624 || record.Id == 4634 || record.Id == 4647) &&
                !IsRelevantInteractiveAuthentication(record.Id, fields))
                return true;

            if (record.Id == 4625 && !IsRelevantFailedAuthentication(fields))
                return true;

            // Windows can emit two linked 4624 records for one interactive sign-in
            // (for example the normal and elevated/UAC tokens). Preserve one logical
            // USER_LOGON event instead of duplicating the same user action.
            if (record.Id == 4624 && IsDuplicateLinkedInteractiveLogon(fields))
                return true;

            if ((record.Id == 4634 || record.Id == 4647) && IsDuplicateLogoff(fields))
                return true;

            if (record.Id == 4688 && !IsImportantProcessEvent(fields))
                return true;

            Dictionary<string, object> normalized = new Dictionary<string, object>();
            normalized["event_id"] = record.Id;
            normalized["record_id"] = record.RecordId.HasValue ? (object)record.RecordId.Value : null;
            normalized["provider"] = record.ProviderName;
            normalized["computer"] = record.MachineName;
            normalized["sensor"] = "Windows Security";
            normalized["forensic_strength"] = "PRIMARY";
            normalized["actor_proven"] = true;
            normalized["evidence_source"] = "windows-security";
            foreach (KeyValuePair<string, string> item in fields)
                normalized[item.Key] = item.Value;

            string username = ResolveSecurityUsername(record.Id, fields);
            string sourceIp = First(fields, "IpAddress", "ClientAddress", "SourceNetworkAddress", "SourceAddress");
            string destinationIp = First(fields, "DestAddress", "DestinationAddress");
            string processName = First(fields, "NewProcessName", "ProcessName", "CallerProcessName");
            object processId = ToProcessId(First(fields, "NewProcessId", "ProcessId"));
            string sessionId = First(fields, "TargetLogonId", "SubjectLogonId");

            normalized["normalized_event_type"] = eventType;
            normalized["category"] = category;
            normalized["action"] = action;
            if (!String.IsNullOrWhiteSpace(username)) normalized["username"] = username;
            if (!String.IsNullOrWhiteSpace(processName)) normalized["process_name"] = processName;

            Dictionary<string, object> payload = new Dictionary<string, object>
            {
                { "source_uuid", cfg.SourceUuid },
                { "event_uuid", DeterministicGuid(cfg.SourceUuid + ":security:" + record.RecordId.Value).ToString() },
                { "event_type", eventType },
                { "category", category },
                { "severity", severity },
                { "action", action },
                { "original_timestamp", record.TimeCreated.HasValue ? record.TimeCreated.Value.ToUniversalTime().ToString("o") : null },
                { "hostname", record.MachineName },
                { "username", EmptyToNull(username) },
                { "source_ip", EmptyToNull(sourceIp) },
                { "source_port", ToPort(First(fields, "SourcePort")) },
                { "destination_ip", EmptyToNull(destinationIp) },
                { "destination_port", ToPort(First(fields, "DestPort", "DestinationPort")) },
                { "process_name", EmptyToNull(Limit(processName, 255)) },
                { "process_id", processId },
                { "session_id", EmptyToNull(sessionId) },
                { "raw_event", xml },
                { "normalized_data", normalized },
                { "parser_name", "windows-authentication-balanced" },
                { "parser_version", "1.4.5" }
            };
            return EvidenceSpool.QueueForDelivery(cfg, payload);
        }

        private static bool TryClassifySecurityEvent(
            int eventId,
            Dictionary<string, string> fields,
            out string eventType,
            out string category,
            out string severity,
            out string action)
        {
            eventType = null;
            category = null;
            severity = null;
            action = null;

            if (eventId == 4624)
            {
                string logonType = First(fields, "LogonType") ?? "";
                if (logonType == "2") eventType = "USER_LOGON";
                else if (logonType == "7") eventType = "USER_UNLOCKED";
                else if (logonType == "10") eventType = "REMOTE_USER_LOGON";
                else if (logonType == "11") eventType = "USER_LOGON";
                else return false;
                category = "AUTHENTICATION";
                severity = logonType == "10" ? "MEDIUM" : "LOW";
                action = logonType == "7" ? "UNLOCK" : "ALLOW";
                return true;
            }

            if (eventId == 4625)
            {
                string logonType = First(fields, "LogonType") ?? "";
                if (logonType == "2") eventType = "USER_LOGON_FAILED";
                else if (logonType == "7") eventType = "USER_UNLOCK_FAILED";
                else if (logonType == "10") eventType = "REMOTE_USER_LOGON_FAILED";
                else if (logonType == "11") eventType = "USER_LOGON_FAILED";
                else return false;
                category = "AUTHENTICATION";
                severity = "MEDIUM";
                action = "DENY";
                return true;
            }

            if (eventId == 4634 || eventId == 4647)
            {
                eventType = "USER_LOGOFF";
                category = "AUTHENTICATION";
                severity = "INFO";
                action = "LOGOFF";
                return true;
            }
            if (eventId == 4688)
            {
                eventType = "PROCESS_CREATED";
                category = "PROCESS";
                severity = "LOW";
                action = "CREATE";
                return true;
            }
            if (eventId == 4697) return SetClassification(out eventType, out category, out severity, out action, "SERVICE_INSTALLED", "PERSISTENCE", "HIGH", "CREATE");
            if (eventId == 4698) return SetClassification(out eventType, out category, out severity, out action, "SCHEDULED_TASK_CREATED", "PERSISTENCE", "MEDIUM", "CREATE");
            if (eventId == 4699) return SetClassification(out eventType, out category, out severity, out action, "SCHEDULED_TASK_DELETED", "PERSISTENCE", "MEDIUM", "DELETE");
            if (eventId == 4702) return SetClassification(out eventType, out category, out severity, out action, "SCHEDULED_TASK_UPDATED", "PERSISTENCE", "MEDIUM", "MODIFY");
            if (eventId == 4719) return SetClassification(out eventType, out category, out severity, out action, "AUDIT_POLICY_CHANGED", "DEFENSE_EVASION", "HIGH", "MODIFY");
            if (eventId == 4720) return SetClassification(out eventType, out category, out severity, out action, "USER_CREATED", "IDENTITY", "HIGH", "CREATE");
            if (eventId == 4722) return SetClassification(out eventType, out category, out severity, out action, "USER_ENABLED", "IDENTITY", "MEDIUM", "ENABLE");
            if (eventId == 4723) return SetClassification(out eventType, out category, out severity, out action, "PASSWORD_CHANGE_ATTEMPT", "IDENTITY", "MEDIUM", "MODIFY");
            if (eventId == 4724) return SetClassification(out eventType, out category, out severity, out action, "PASSWORD_RESET_ATTEMPT", "IDENTITY", "HIGH", "MODIFY");
            if (eventId == 4725) return SetClassification(out eventType, out category, out severity, out action, "USER_DISABLED", "IDENTITY", "HIGH", "DISABLE");
            if (eventId == 4726) return SetClassification(out eventType, out category, out severity, out action, "USER_DELETED", "IDENTITY", "HIGH", "DELETE");
            if (eventId == 4728) return SetClassification(out eventType, out category, out severity, out action, "GLOBAL_GROUP_MEMBER_ADDED", "IDENTITY", "HIGH", "ADD");
            if (eventId == 4729) return SetClassification(out eventType, out category, out severity, out action, "GLOBAL_GROUP_MEMBER_REMOVED", "IDENTITY", "HIGH", "REMOVE");
            if (eventId == 4732) return SetClassification(out eventType, out category, out severity, out action, "LOCAL_GROUP_MEMBER_ADDED", "IDENTITY", "HIGH", "ADD");
            if (eventId == 4733) return SetClassification(out eventType, out category, out severity, out action, "LOCAL_GROUP_MEMBER_REMOVED", "IDENTITY", "HIGH", "REMOVE");
            if (eventId == 4738) return SetClassification(out eventType, out category, out severity, out action, "USER_ACCOUNT_CHANGED", "IDENTITY", "MEDIUM", "MODIFY");
            if (eventId == 4740) return SetClassification(out eventType, out category, out severity, out action, "ACCOUNT_LOCKED", "AUTHENTICATION", "MEDIUM", "LOCK");
            if (eventId == 4946) return SetClassification(out eventType, out category, out severity, out action, "FIREWALL_RULE_ADDED", "NETWORK", "HIGH", "CREATE");
            if (eventId == 4947) return SetClassification(out eventType, out category, out severity, out action, "FIREWALL_RULE_MODIFIED", "NETWORK", "HIGH", "MODIFY");
            if (eventId == 4948) return SetClassification(out eventType, out category, out severity, out action, "FIREWALL_RULE_DELETED", "NETWORK", "HIGH", "DELETE");
            if (eventId == 1102) return SetClassification(out eventType, out category, out severity, out action, "AUDIT_LOG_CLEARED", "DEFENSE_EVASION", "CRITICAL", "CLEAR");
            return false;
        }

        private static bool SetClassification(
            out string eventType,
            out string category,
            out string severity,
            out string action,
            string valueEventType,
            string valueCategory,
            string valueSeverity,
            string valueAction)
        {
            eventType = valueEventType;
            category = valueCategory;
            severity = valueSeverity;
            action = valueAction;
            return true;
        }

        private static bool IsRelevantInteractiveAuthentication(int eventId, Dictionary<string, string> fields)
        {
            string username = eventId == 4647
                ? First(fields, "SubjectUserName", "TargetUserName")
                : First(fields, "TargetUserName", "SubjectUserName");
            if (!IsHumanAccount(username)) return false;

            // 4647 is explicitly user-initiated logoff.
            if (eventId == 4647) return true;

            string logonType = First(fields, "LogonType") ?? "";

            // 4634 closes many background/service sessions. Keep only sessions
            // that correspond to a real interactive or remote interactive user.
            if (eventId == 4634)
                return logonType == "2" || logonType == "10" ||
                       (logonType == "11" && IsUser32InteractiveLogon(fields));

            // 4624: keyboard sign-in, unlock, RDP, and strictly validated cached sign-in.
            if (logonType == "2" || logonType == "7" || logonType == "10") return true;
            if (logonType == "11") return IsUser32InteractiveLogon(fields);
            return false;
        }

        private static bool IsRelevantFailedAuthentication(Dictionary<string, string> fields)
        {
            string username = First(fields, "TargetUserName", "SubjectUserName");
            if (!IsHumanAccount(username)) return false;
            string logonType = First(fields, "LogonType") ?? "";
            if (logonType == "2" || logonType == "7" || logonType == "10") return true;
            if (logonType == "11") return IsUser32InteractiveLogon(fields);
            return false;
        }

        private static bool IsUser32InteractiveLogon(Dictionary<string, string> fields)
        {
            string logonProcess = First(fields, "LogonProcessName") ?? "";
            if (logonProcess.Equals("User32", StringComparison.OrdinalIgnoreCase)) return true;

            string processName = First(fields, "ProcessName") ?? "";
            return processName.EndsWith("\\winlogon.exe", StringComparison.OrdinalIgnoreCase) ||
                   processName.EndsWith("/winlogon.exe", StringComparison.OrdinalIgnoreCase);
        }

        private bool IsDuplicateLinkedInteractiveLogon(Dictionary<string, string> fields)
        {
            string targetLogonId = First(fields, "TargetLogonId") ?? "";
            string linkedLogonId = First(fields, "TargetLinkedLogonId") ?? "";

            // No linked token => this is not the duplicate pattern we are targeting.
            if (String.IsNullOrWhiteSpace(targetLogonId) ||
                String.IsNullOrWhiteSpace(linkedLogonId) ||
                linkedLogonId.Equals("0x0", StringComparison.OrdinalIgnoreCase) ||
                linkedLogonId.Equals("0", StringComparison.OrdinalIgnoreCase) ||
                targetLogonId.Equals(linkedLogonId, StringComparison.OrdinalIgnoreCase))
                return false;

            string username = First(fields, "TargetUserName", "SubjectUserName") ?? "";
            string logonType = First(fields, "LogonType") ?? "";

            // Create the same canonical key regardless of which half of the
            // linked pair Windows reports first.
            string first = targetLogonId;
            string second = linkedLogonId;
            if (String.Compare(first, second, StringComparison.OrdinalIgnoreCase) > 0)
            {
                string swap = first;
                first = second;
                second = swap;
            }

            string key = "LINKED_LOGON|" + username + "|" + logonType + "|" +
                         first.ToLowerInvariant() + "|" + second.ToLowerInvariant();

            DateTime now = DateTime.UtcNow;
            lock (_fileEventSync)
            {
                DateTime previous;
                if (_recentAuthEvents.TryGetValue(key, out previous) &&
                    (now - previous).TotalSeconds < 15)
                    return true;

                _recentAuthEvents[key] = now;

                if (_recentAuthEvents.Count > 1000)
                {
                    DateTime cutoff = now.AddMinutes(-10);
                    List<string> stale = _recentAuthEvents
                        .Where(delegate(KeyValuePair<string, DateTime> item) { return item.Value < cutoff; })
                        .Select(delegate(KeyValuePair<string, DateTime> item) { return item.Key; })
                        .ToList();
                    foreach (string staleKey in stale) _recentAuthEvents.Remove(staleKey);
                }
            }

            return false;
        }

        private bool IsDuplicateLogoff(Dictionary<string, string> fields)
        {
            string username = First(fields, "TargetUserName", "SubjectUserName") ?? "";
            string logonId = First(fields, "TargetLogonId", "SubjectLogonId") ?? "";
            string key = "LOGOFF|" + username + "|" + logonId;
            DateTime now = DateTime.UtcNow;
            lock (_fileEventSync)
            {
                DateTime previous;
                if (_recentAuthEvents.TryGetValue(key, out previous) &&
                    (now - previous).TotalSeconds < 10)
                    return true;
                _recentAuthEvents[key] = now;
                if (_recentAuthEvents.Count > 1000)
                {
                    DateTime cutoff = now.AddMinutes(-10);
                    List<string> stale = _recentAuthEvents
                        .Where(delegate(KeyValuePair<string, DateTime> item) { return item.Value < cutoff; })
                        .Select(delegate(KeyValuePair<string, DateTime> item) { return item.Key; })
                        .ToList();
                    foreach (string staleKey in stale) _recentAuthEvents.Remove(staleKey);
                }
            }
            return false;
        }

        private static bool IsHumanAccount(string username)
        {
            if (String.IsNullOrWhiteSpace(username) || username == "-") return false;
            if (IsServiceIdentity(username)) return false;
            if (username.Equals("ANONYMOUS LOGON", StringComparison.OrdinalIgnoreCase)) return false;
            if (username.StartsWith("DWM-", StringComparison.OrdinalIgnoreCase)) return false;
            if (username.StartsWith("UMFD-", StringComparison.OrdinalIgnoreCase)) return false;
            return true;
        }

        private static string ResolveSecurityUsername(int eventId, Dictionary<string, string> fields)
        {
            string username;
            string domain;
            if (eventId == 4634 || eventId == 4647 || eventId == 4688 || eventId == 1102)
            {
                username = First(fields, "SubjectUserName", "TargetUserName", "AccountName");
                domain = First(fields, "SubjectDomainName", "TargetDomainName");
            }
            else
            {
                username = First(fields, "TargetUserName", "SubjectUserName", "AccountName");
                domain = First(fields, "TargetDomainName", "SubjectDomainName");
            }

            if (String.IsNullOrWhiteSpace(username) || username == "-") return null;
            if (!String.IsNullOrWhiteSpace(domain) && domain != "-" &&
                !username.Contains("\\"))
                return domain + "\\" + username;
            return username;
        }

        private static bool IsImportantProcessEvent(Dictionary<string, string> fields)
        {
            string username = First(fields, "SubjectUserName", "TargetUserName");
            if (!IsHumanAccount(username)) return false;

            string processName = First(fields, "NewProcessName", "ProcessName");
            if (String.IsNullOrWhiteSpace(processName) || processName == "-") return false;

            string exe;
            try { exe = Path.GetFileName(processName).ToLowerInvariant(); }
            catch { exe = processName.ToLowerInvariant(); }

            string[] alwaysImportant = new string[]
            {
                "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
                "mshta.exe", "rundll32.exe", "reg.exe", "regedit.exe", "sc.exe",
                "net.exe", "net1.exe", "netsh.exe", "wmic.exe", "schtasks.exe",
                "taskkill.exe", "certutil.exe", "bitsadmin.exe", "wevtutil.exe",
                "auditpol.exe", "bcdedit.exe", "whoami.exe", "runas.exe",
                "psexec.exe", "procdump.exe", "robocopy.exe", "xcopy.exe",
                "ftp.exe", "ssh.exe", "scp.exe", "curl.exe"
            };
            if (alwaysImportant.Contains(exe)) return true;

            string[] knownNoise = new string[]
            {
                "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe",
                "whatsapp.exe", "teams.exe", "ms-teams.exe", "onedrive.exe",
                "explorer.exe", "searchhost.exe", "searchindexer.exe", "runtimebroker.exe",
                "conhost.exe", "dllhost.exe", "taskhostw.exe", "backgroundtaskhost.exe",
                "applicationframehost.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
                "securityhealthsystray.exe", "textinputhost.exe", "ctfmon.exe"
            };
            if (knownNoise.Contains(exe)) return false;

            string normalizedPath = processName.Replace('/', '\\');
            string windowsRoot = Environment.GetEnvironmentVariable("WINDIR") ?? "C:\\Windows";
            if (IsPathInside(normalizedPath, windowsRoot)) return false;

            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string parentName = First(fields, "ParentProcessName", "CreatorProcessName");
            string parentExe = null;
            try { if (!String.IsNullOrWhiteSpace(parentName)) parentExe = Path.GetFileName(parentName); } catch { }

            // A non-system process directly launched by Explorer is useful timeline evidence.
            if (!String.IsNullOrWhiteSpace(parentExe) &&
                parentExe.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
                return true;

            // Executables from user-writable locations are investigation-relevant.
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!String.IsNullOrWhiteSpace(userProfile) && IsPathInside(normalizedPath, userProfile))
                return true;

            // Ordinary Program Files background helpers are intentionally not collected
            // unless they matched an explicit high-value executable above.
            if ((!String.IsNullOrWhiteSpace(programFiles) && IsPathInside(normalizedPath, programFiles)) ||
                (!String.IsNullOrWhiteSpace(programFilesX86) && IsPathInside(normalizedPath, programFilesX86)))
                return false;

            // Unknown executable outside Windows/Program Files is worth preserving.
            return true;
        }

        private static string Limit(string value, int maxLength)
        {
            if (String.IsNullOrEmpty(value) || maxLength <= 0) return value;
            return value.Length <= maxLength ? value : value.Substring(0, maxLength);
        }

        private static string PrimaryIPv4(string value)
        {
            if (String.IsNullOrWhiteSpace(value)) return null;
            string[] parts = value.Split(new char[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
            return parts.Length == 0 ? null : parts[0].Trim();
        }

        private static object ToProcessId(string value)
        {
            if (String.IsNullOrWhiteSpace(value) || value == "-") return null;
            try
            {
                string v = value.Trim();
                long id;
                if (v.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                    id = Convert.ToInt64(v.Substring(2), 16);
                else if (!Int64.TryParse(v, out id))
                    return null;
                if (id < 0 || id > Int32.MaxValue) return null;
                return (int)id;
            }
            catch { return null; }
        }

        private bool TryQueueAuditedFileOpen(
            CollectorConfig cfg,
            EventRecord record,
            Dictionary<string, string> fields,
            string xml)
        {
            string objectName = First(fields, "ObjectName");
            if (String.IsNullOrWhiteSpace(objectName)) return false;
            if (!IsMonitoredPath(objectName) || ShouldIgnorePath(objectName)) return false;

            string objectType = First(fields, "ObjectType");
            if (!String.IsNullOrWhiteSpace(objectType) &&
                !objectType.Equals("File", StringComparison.OrdinalIgnoreCase))
                return false;

            string itemKind = DetermineItemKind(objectName);
            if (String.Equals(itemKind, "DIRECTORY", StringComparison.OrdinalIgnoreCase))
                return false;

            long accessMask;
            if (!TryParseAccessMask(First(fields, "AccessMask"), out accessMask))
                return false;

            // FILE_READ_DATA / FILE_LIST_DIRECTORY = 0x0001.
            // For FILE_OPENED we require proven read access; write/delete-only
            // records remain normal Windows Security evidence.
            if ((accessMask & 0x0001L) == 0)
                return false;

            string subjectUser = First(fields, "SubjectUserName", "TargetUserName");
            if (IsServiceIdentity(subjectUser))
                return false;

            string subjectDomain = First(fields, "SubjectDomainName", "TargetDomainName");
            string username = subjectUser;
            if (!String.IsNullOrWhiteSpace(subjectDomain) &&
                !String.IsNullOrWhiteSpace(subjectUser))
                username = subjectDomain + "\\" + subjectUser;

            string processName = First(fields, "ProcessName", "NewProcessName", "CallerProcessName");
            string processId = First(fields, "ProcessId", "NewProcessId");
            if (IsNoisyFileOpenProcess(processName)) return false;
            string openKey = objectName + "|" + (username ?? "") + "|" + (processName ?? "");

            lock (_fileEventSync)
            {
                DateTime now = DateTime.UtcNow;
                DateTime previous;
                if (_recentAuditedOpens.TryGetValue(openKey, out previous) &&
                    (now - previous).TotalSeconds < 5)
                    return true;

                _recentAuditedOpens[openKey] = now;
                CleanupRecentAuditedOpens(now);
            }

            Dictionary<string, object> normalized = new Dictionary<string, object>
            {
                { "event_id", 4663 },
                { "source_event_id", 4663 },
                { "record_id", record.RecordId.HasValue ? (object)record.RecordId.Value : null },
                { "sensor", "Windows Security Object Access" },
                { "change_type", "FILE_OPENED" },
                { "file_name", Path.GetFileName(objectName) },
                { "path", objectName },
                { "object_name", objectName },
                { "ObjectName", objectName },
                { "object_kind", "FILE" },
                { "username", EmptyToNull(username) },
                { "process_name", EmptyToNull(processName) },
                { "process_id", ToProcessId(processId) },
                { "access_mask", "0x" + accessMask.ToString("X") },
                { "actor_proven", true },
                { "attribution", "WINDOWS_SECURITY_AUDIT_PROVEN" },
                { "forensic_strength", "PRIMARY" },
                { "evidence_source", "windows-security-4663" }
            };

            Dictionary<string, object> payload = new Dictionary<string, object>
            {
                { "source_uuid", cfg.SourceUuid },
                { "event_uuid", DeterministicGuid(cfg.SourceUuid + ":security:" + record.RecordId.Value + ":file-open").ToString() },
                { "event_type", "FILE_OPENED" },
                { "category", "FILE_SYSTEM" },
                { "severity", "LOW" },
                { "action", "OPEN" },
                { "original_timestamp", record.TimeCreated.HasValue ? record.TimeCreated.Value.ToUniversalTime().ToString("o") : DateTime.UtcNow.ToString("o") },
                { "hostname", record.MachineName },
                { "username", EmptyToNull(username) },
                { "process_name", EmptyToNull(Limit(processName, 255)) },
                { "process_id", ToProcessId(processId) },
                { "raw_event", xml },
                { "normalized_data", normalized },
                { "parser_name", "windows-security-object-access" },
                { "parser_version", "1.4.5" }
            };

            return EvidenceSpool.QueueForDelivery(cfg, payload);
        }

        private static bool IsNoisyFileOpenProcess(string processName)
        {
            if (String.IsNullOrWhiteSpace(processName)) return false;
            string exe;
            try { exe = Path.GetFileName(processName).ToLowerInvariant(); }
            catch { exe = processName.ToLowerInvariant(); }

            string[] noise = new string[]
            {
                "searchindexer.exe", "searchhost.exe", "msmpeng.exe", "mssense.exe",
                "onedrive.exe", "svchost.exe", "system", "dllhost.exe"
            };
            return noise.Contains(exe);
        }

        private static bool TryParseAccessMask(string value, out long accessMask)
        {
            accessMask = 0;
            if (String.IsNullOrWhiteSpace(value)) return false;
            try
            {
                string textValue = value.Trim();
                if (textValue.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                {
                    accessMask = Convert.ToInt64(textValue.Substring(2), 16);
                    return true;
                }
                return Int64.TryParse(textValue, out accessMask);
            }
            catch { return false; }
        }

        private static bool IsServiceIdentity(string username)
        {
            if (String.IsNullOrWhiteSpace(username)) return false;
            return username.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase)
                || username.Equals("LOCAL SERVICE", StringComparison.OrdinalIgnoreCase)
                || username.Equals("NETWORK SERVICE", StringComparison.OrdinalIgnoreCase)
                || username.EndsWith("$", StringComparison.OrdinalIgnoreCase);
        }

        private void CleanupRecentAuditedOpens(DateTime now)
        {
            if (_recentAuditedOpens.Count < 2000) return;
            DateTime cutoff = now.AddMinutes(-10);
            List<string> stale = _recentAuditedOpens
                .Where(delegate(KeyValuePair<string, DateTime> item) { return item.Value < cutoff; })
                .Select(delegate(KeyValuePair<string, DateTime> item) { return item.Key; })
                .ToList();
            foreach (string key in stale) _recentAuditedOpens.Remove(key);
        }

        private void CheckNetworkState(CollectorConfig cfg)
        {
            Dictionary<string, NetworkAdapterSnapshot> current = CaptureNetworkState();
            Dictionary<string, NetworkAdapterSnapshot> previous;

            lock (_networkSync)
            {
                if (!_networkBaselineReady)
                {
                    _networkState.Clear();
                    foreach (KeyValuePair<string, NetworkAdapterSnapshot> item in current)
                        _networkState[item.Key] = item.Value;
                    _networkBaselineReady = true;
                    ConfigStore.Log("Network baseline initialized. Active physical adapters=" + current.Count);
                    return;
                }

                previous = new Dictionary<string, NetworkAdapterSnapshot>(_networkState, StringComparer.OrdinalIgnoreCase);
                _networkState.Clear();
                foreach (KeyValuePair<string, NetworkAdapterSnapshot> item in current)
                    _networkState[item.Key] = item.Value;
            }

            foreach (KeyValuePair<string, NetworkAdapterSnapshot> item in current)
            {
                NetworkAdapterSnapshot oldValue;
                if (!previous.TryGetValue(item.Key, out oldValue))
                {
                    EmitNetworkStateEvent(cfg, "NETWORK_CONNECTED", "CONNECT", null, item.Value);
                    continue;
                }

                // netsh can occasionally fail to return the current SSID for one poll.
                // Preserve the previous known SSID so a transient query failure does not
                // create a false network-change event.
                if (String.IsNullOrWhiteSpace(item.Value.Ssid) && !String.IsNullOrWhiteSpace(oldValue.Ssid))
                    item.Value.Ssid = oldValue.Ssid;

                if (!String.IsNullOrWhiteSpace(oldValue.IPv4) &&
                    !String.IsNullOrWhiteSpace(item.Value.IPv4) &&
                    !String.Equals(oldValue.IPv4, item.Value.IPv4, StringComparison.OrdinalIgnoreCase))
                    EmitNetworkStateEvent(cfg, "IP_CHANGED", "MODIFY", oldValue, item.Value);

                // SSID/network changes are emitted only when both values are real.
                if (!String.IsNullOrWhiteSpace(oldValue.Ssid) &&
                    !String.IsNullOrWhiteSpace(item.Value.Ssid) &&
                    !String.Equals(oldValue.Ssid, item.Value.Ssid, StringComparison.OrdinalIgnoreCase))
                    EmitNetworkStateEvent(cfg, "NETWORK_CHANGED", "MODIFY", oldValue, item.Value);
            }

            foreach (KeyValuePair<string, NetworkAdapterSnapshot> item in previous)
            {
                if (!current.ContainsKey(item.Key))
                    EmitNetworkStateEvent(cfg, "NETWORK_DISCONNECTED", "DISCONNECT", item.Value, null);
            }
        }

        private Dictionary<string, NetworkAdapterSnapshot> CaptureNetworkState()
        {
            Dictionary<string, NetworkAdapterSnapshot> result =
                new Dictionary<string, NetworkAdapterSnapshot>(StringComparer.OrdinalIgnoreCase);
            string wifiSsid = null;
            bool ssidFetched = false;

            try
            {
                foreach (NetworkInterface networkInterface in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (networkInterface == null || networkInterface.OperationalStatus != OperationalStatus.Up)
                        continue;
                    if (!IsRelevantNetworkInterface(networkInterface)) continue;

                    IPInterfaceProperties properties;
                    try { properties = networkInterface.GetIPProperties(); }
                    catch { continue; }

                    List<string> addresses = new List<string>();
                    foreach (UnicastIPAddressInformation address in properties.UnicastAddresses)
                    {
                        if (address == null || address.Address == null) continue;
                        if (address.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        string value = address.Address.ToString();
                        if (String.IsNullOrWhiteSpace(value) || value.StartsWith("127.") || value.StartsWith("169.254."))
                            continue;
                        addresses.Add(value);
                    }
                    addresses.Sort(StringComparer.OrdinalIgnoreCase);
                    if (addresses.Count == 0) continue;

                    string gateway = null;
                    try
                    {
                        GatewayIPAddressInformation gatewayInfo = properties.GatewayAddresses
                            .FirstOrDefault(delegate(GatewayIPAddressInformation item)
                            {
                                return item != null && item.Address != null &&
                                       item.Address.AddressFamily == AddressFamily.InterNetwork;
                            });
                        if (gatewayInfo != null) gateway = gatewayInfo.Address.ToString();
                    }
                    catch { }

                    string ssid = null;
                    if (networkInterface.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)
                    {
                        if (!ssidFetched)
                        {
                            wifiSsid = TryGetWifiSsid();
                            ssidFetched = true;
                        }
                        ssid = wifiSsid;
                    }

                    string key = !String.IsNullOrWhiteSpace(networkInterface.Id)
                        ? networkInterface.Id
                        : networkInterface.Name;
                    if (String.IsNullOrWhiteSpace(key)) continue;

                    string mac = null;
                    try
                    {
                        PhysicalAddress physical = networkInterface.GetPhysicalAddress();
                        if (physical != null)
                        {
                            string raw = physical.ToString();
                            if (!String.IsNullOrWhiteSpace(raw))
                            {
                                List<string> pairs = new List<string>();
                                for (int i = 0; i + 1 < raw.Length; i += 2)
                                    pairs.Add(raw.Substring(i, 2));
                                mac = String.Join(":", pairs.ToArray());
                            }
                        }
                    }
                    catch { }

                    result[key] = new NetworkAdapterSnapshot
                    {
                        Id = key,
                        Name = networkInterface.Name,
                        Description = networkInterface.Description,
                        InterfaceType = networkInterface.NetworkInterfaceType.ToString(),
                        IPv4 = String.Join(",", addresses.ToArray()),
                        Gateway = gateway,
                        MacAddress = mac,
                        Ssid = ssid
                    };
                }
            }
            catch (Exception ex)
            {
                ConfigStore.Log("Network state capture warning: " + ex.Message);
            }

            return result;
        }

        private static bool IsRelevantNetworkInterface(NetworkInterface networkInterface)
        {
            NetworkInterfaceType type = networkInterface.NetworkInterfaceType;
            if (type != NetworkInterfaceType.Ethernet &&
                type != NetworkInterfaceType.GigabitEthernet &&
                type != NetworkInterfaceType.FastEthernetFx &&
                type != NetworkInterfaceType.FastEthernetT &&
                type != NetworkInterfaceType.Wireless80211)
                return false;

            string combined = ((networkInterface.Name ?? "") + " " + (networkInterface.Description ?? "")).ToLowerInvariant();
            string[] virtualHints = new string[]
            {
                "virtual", "vmware", "virtualbox", "hyper-v", "vethernet", "loopback",
                "tunnel", "teredo", "bluetooth", "npcap", "docker", "wsl"
            };
            foreach (string hint in virtualHints)
            {
                if (combined.Contains(hint)) return false;
            }
            return true;
        }

        private static string TryGetWifiSsid()
        {
            try
            {
                ProcessStartInfo startInfo = new ProcessStartInfo();
                startInfo.FileName = "netsh";
                startInfo.Arguments = "wlan show interfaces";
                startInfo.UseShellExecute = false;
                startInfo.CreateNoWindow = true;
                startInfo.RedirectStandardOutput = true;
                startInfo.RedirectStandardError = true;
                using (Process process = Process.Start(startInfo))
                {
                    if (process == null) return null;
                    string output = process.StandardOutput.ReadToEnd();
                    process.WaitForExit(3000);
                    foreach (string line in output.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.None))
                    {
                        string trimmed = line.Trim();
                        if (trimmed.StartsWith("BSSID", StringComparison.OrdinalIgnoreCase)) continue;
                        if (trimmed.StartsWith("SSID", StringComparison.OrdinalIgnoreCase))
                        {
                            int colon = trimmed.IndexOf(':');
                            if (colon >= 0 && colon + 1 < trimmed.Length)
                            {
                                string value = trimmed.Substring(colon + 1).Trim();
                                if (!String.IsNullOrWhiteSpace(value)) return value;
                            }
                        }
                    }
                }
            }
            catch { }
            return null;
        }

        private void EmitNetworkStateEvent(
            CollectorConfig cfg,
            string eventType,
            string action,
            NetworkAdapterSnapshot oldValue,
            NetworkAdapterSnapshot newValue)
        {
            NetworkAdapterSnapshot effective = newValue ?? oldValue;
            if (effective == null) return;

            Dictionary<string, object> normalized = new Dictionary<string, object>
            {
                { "event_id", "AGENT" },
                { "sensor", "Windows Network State" },
                { "change_type", eventType },
                { "adapter_id", effective.Id },
                { "adapter_name", effective.Name },
                { "adapter_description", effective.Description },
                { "adapter_type", effective.InterfaceType },
                { "ipv4", effective.IPv4 },
                { "gateway", effective.Gateway },
                { "mac_address", effective.MacAddress },
                { "ssid", effective.Ssid },
                { "actor_proven", false },
                { "attribution", "OBSERVED_NETWORK_STATE" },
                { "forensic_strength", "SUPPLEMENTAL" },
                { "evidence_source", "windows-network-state" }
            };

            if (oldValue != null)
            {
                normalized["old_ipv4"] = oldValue.IPv4;
                normalized["old_ssid"] = oldValue.Ssid;
                normalized["old_adapter_name"] = oldValue.Name;
            }
            if (newValue != null)
            {
                normalized["new_ipv4"] = newValue.IPv4;
                normalized["new_ssid"] = newValue.Ssid;
                normalized["new_adapter_name"] = newValue.Name;
            }

            string raw = new JavaScriptSerializer().Serialize(normalized);
            Dictionary<string, object> payload = new Dictionary<string, object>
            {
                { "source_uuid", cfg.SourceUuid },
                { "event_uuid", Guid.NewGuid().ToString() },
                { "event_type", eventType },
                { "category", "NETWORK" },
                { "severity", "LOW" },
                { "action", action },
                { "original_timestamp", DateTime.UtcNow.ToString("o") },
                { "hostname", Environment.MachineName },
                { "source_ip", EmptyToNull(PrimaryIPv4(newValue == null ? oldValue.IPv4 : newValue.IPv4)) },
                { "raw_event", raw },
                { "normalized_data", normalized },
                { "parser_name", "windows-network-state" },
                { "parser_version", "1.4.5" }
            };
            EvidenceSpool.QueueForDelivery(cfg, payload);
        }

        private void SendHeartbeat(CollectorConfig cfg, int cycleEvents)
        {
            Dictionary<string, object> payload = new Dictionary<string, object>
            {
                { "status", "ONLINE" },
                { "events_per_minute", cycleEvents * Math.Max(1, (60 / Math.Max(1, cfg.PollSeconds))) },
                { "queue_size", EvidenceSpool.Count() },
                { "hostname", Environment.MachineName },
                { "ip_address", NetworkIdentity.LocalIPv4() },
                { "operating_system", Environment.OSVersion.VersionString },
                { "version", Enrollment.AgentVersion },
                { "details", new Dictionary<string, object>
                    {
                        { "log", "Security" },
                        { "last_record_id", cfg.LastRecordId },
                        { "balanced_user_data_watchers", _watchers.Count },
                        { "authentication_low_noise_profile", true },
                        { "network_state_low_noise_monitoring", true },
                        { "network_connection_telemetry_5156_collected", false },
                        { "file_open_requires_windows_audit_4663", true },
                        { "event_delivery", "durable_single_sender_spool" },
                        { "rejected_evidence_path", ConfigStore.RejectedPath }
                    }
                }
            };
            try
            {
                ApiClient.Post(cfg.ServerUrl + "/api/v1/ingest/heartbeat", payload, EvidenceSpool.Headers(cfg));
            }
            catch (Exception ex)
            {
                ConfigStore.Log("Heartbeat warning: " + ex.Message);
            }
        }

        private void StartFileWatchers()
        {
            StopFileWatchers();

            List<string> roots = DiscoverBalancedMonitoringRoots();
            foreach (string root in roots)
            {
                try
                {
                    if (!Directory.Exists(root)) continue;

                    FileSystemWatcher watcher = new FileSystemWatcher(root);
                    watcher.IncludeSubdirectories = true;

                    // Deliberately keep the notification set narrow.
                    // Security changes and every metadata change are not useful here
                    // and greatly increase FileSystemWatcher buffer pressure.
                    watcher.NotifyFilter =
                        NotifyFilters.FileName |
                        NotifyFilters.DirectoryName |
                        NotifyFilters.LastWrite |
                        NotifyFilters.Size |
                        NotifyFilters.CreationTime;

                    watcher.InternalBufferSize = 32768;
                    watcher.Created += delegate(object sender, FileSystemEventArgs e)
                    {
                        QueueObservedFileActivity("FILE_CREATED", "CREATE", e.FullPath, null);
                    };
                    watcher.Changed += delegate(object sender, FileSystemEventArgs e)
                    {
                        QueueObservedFileActivity("FILE_MODIFIED", "MODIFY", e.FullPath, null);
                    };
                    watcher.Deleted += delegate(object sender, FileSystemEventArgs e)
                    {
                        QueueObservedFileActivity("FILE_DELETED", "DELETE", e.FullPath, null);
                    };
                    watcher.Renamed += delegate(object sender, RenamedEventArgs e)
                    {
                        QueueObservedFileActivity("FILE_RENAMED", "RENAME", e.FullPath, e.OldFullPath);
                    };
                    string capturedRoot = root;
                    watcher.Error += delegate(object sender, ErrorEventArgs e)
                    {
                        HandleWatcherError(watcher, capturedRoot, e);
                    };

                    watcher.EnableRaisingEvents = true;
                    _watchers.Add(watcher);
                    _monitoredRoots.Add(Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                    SeedKnownItems(root);
                    ConfigStore.Log("Balanced file monitoring root: " + root);
                }
                catch (Exception ex)
                {
                    ConfigStore.Log("Could not watch user-data root " + root + ": " + ex.Message);
                }
            }

            ConfigStore.Log("Balanced file monitoring active. Roots=" + _watchers.Count);
        }

        private List<string> DiscoverBalancedMonitoringRoots()
        {
            List<string> candidates = new List<string>();
            string systemDrive = Environment.GetEnvironmentVariable("SystemDrive");
            if (String.IsNullOrWhiteSpace(systemDrive)) systemDrive = "C:";
            string usersRoot = Path.Combine(systemDrive + Path.DirectorySeparatorChar, "Users");

            try
            {
                if (Directory.Exists(usersRoot))
                {
                    foreach (string profile in Directory.GetDirectories(usersRoot))
                    {
                        string profileName = Path.GetFileName(profile);
                        if (IsExcludedProfile(profileName)) continue;

                        AddRootCandidate(candidates, Path.Combine(profile, "Desktop"));
                        AddRootCandidate(candidates, Path.Combine(profile, "Documents"));
                        AddRootCandidate(candidates, Path.Combine(profile, "Downloads"));
                        AddRootCandidate(candidates, Path.Combine(profile, "Pictures"));
                        AddRootCandidate(candidates, Path.Combine(profile, "Videos"));
                        AddRootCandidate(candidates, Path.Combine(profile, "Music"));

                        try
                        {
                            foreach (string directory in Directory.GetDirectories(profile, "OneDrive*"))
                                AddRootCandidate(candidates, directory);
                        }
                        catch { }
                    }
                }
            }
            catch (Exception ex)
            {
                ConfigStore.Log("User profile discovery warning: " + ex.Message);
            }

            string publicProfile = Path.Combine(usersRoot, "Public");
            AddRootCandidate(candidates, Path.Combine(publicProfile, "Desktop"));
            AddRootCandidate(candidates, Path.Combine(publicProfile, "Documents"));

            // Remove nested duplicates. If a OneDrive root is monitored, its
            // Documents/Desktop children do not need independent watchers.
            List<string> ordered = candidates
                .Where(delegate(string p) { return Directory.Exists(p); })
                .Select(delegate(string p)
                {
                    try { return Path.GetFullPath(p).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
                    catch { return p; }
                })
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(delegate(string p) { return p.Length; })
                .ToList();

            List<string> finalRoots = new List<string>();
            foreach (string candidate in ordered)
            {
                bool nested = finalRoots.Any(delegate(string existing) { return IsPathInside(candidate, existing); });
                if (!nested) finalRoots.Add(candidate);
            }
            return finalRoots;
        }

        private static bool IsExcludedProfile(string profileName)
        {
            if (String.IsNullOrWhiteSpace(profileName)) return true;
            string[] excluded = new string[]
            {
                "Default", "Default User", "All Users", "WDAGUtilityAccount",
                "defaultuser0"
            };
            return excluded.Any(delegate(string item)
            {
                return profileName.Equals(item, StringComparison.OrdinalIgnoreCase);
            });
        }

        private static void AddRootCandidate(List<string> roots, string path)
        {
            if (String.IsNullOrWhiteSpace(path)) return;
            try
            {
                if (Directory.Exists(path)) roots.Add(path);
            }
            catch { }
        }

        private void SeedKnownItems(string root)
        {
            Stack<string> directories = new Stack<string>();
            directories.Push(root);

            while (directories.Count > 0 && !_stopping)
            {
                lock (_fileEventSync)
                {
                    if (_knownItems.Count >= MaxKnownItems) return;
                }

                string current = directories.Pop();
                if (ShouldIgnorePath(current)) continue;

                try
                {
                    RememberKnownItem(current, "DIRECTORY");
                    foreach (string directory in Directory.GetDirectories(current))
                    {
                        if (!ShouldIgnorePath(directory))
                            directories.Push(directory);
                    }

                    foreach (string file in Directory.GetFiles(current))
                    {
                        if (ShouldIgnorePath(file)) continue;
                        RememberKnownItem(file, "FILE");
                        lock (_fileEventSync)
                        {
                            if (_knownItems.Count >= MaxKnownItems) return;
                        }
                    }
                }
                catch
                {
                    // Access denied / transient directories are intentionally skipped.
                }
            }
        }

        private void StopFileWatchers()
        {
            foreach (FileSystemWatcher watcher in _watchers)
            {
                try
                {
                    watcher.EnableRaisingEvents = false;
                    watcher.Dispose();
                }
                catch { }
            }
            _watchers.Clear();
            _monitoredRoots.Clear();
        }

        private void QueueObservedFileActivity(string eventType, string action, string fullPath, string oldPath)
        {
            if (String.IsNullOrWhiteSpace(fullPath)) return;
            if (ShouldIgnorePath(fullPath) && (String.IsNullOrWhiteSpace(oldPath) || ShouldIgnorePath(oldPath))) return;

            DateTime now = DateTime.UtcNow;
            string itemKind = DetermineItemKind(fullPath);

            lock (_fileEventSync)
            {
                bool wasKnownBefore = _knownItems.ContainsKey(fullPath);

                if (eventType == "FILE_CREATED")
                {
                    RememberKnownItemLocked(fullPath, itemKind);
                    string key = "CREATE|" + fullPath;
                    PendingFileChange pending;
                    if (!_pendingFileEvents.TryGetValue(key, out pending))
                    {
                        pending = new PendingFileChange
                        {
                            EventType = eventType,
                            Action = action,
                            FullPath = fullPath,
                            OldPath = null,
                            ItemKind = itemKind,
                            FirstSeenUtc = now,
                            LastSeenUtc = now,
                            WasKnownBefore = wasKnownBefore
                        };
                        _pendingFileEvents[key] = pending;
                    }
                    else
                    {
                        pending.LastSeenUtc = now;
                        if (pending.ItemKind == "UNKNOWN" && itemKind != "UNKNOWN")
                            pending.ItemKind = itemKind;
                    }
                    return;
                }

                if (eventType == "FILE_MODIFIED")
                {
                    // Directory metadata churn is not treated as a content modification.
                    if (String.Equals(itemKind, "DIRECTORY", StringComparison.OrdinalIgnoreCase))
                        return;

                    RememberKnownItemLocked(fullPath, itemKind);

                    // Initial writes that immediately follow creation are absorbed
                    // into FILE_CREATED instead of creating CREATE + many MODIFY events.
                    if (_pendingFileEvents.ContainsKey("CREATE|" + fullPath))
                        return;

                    string key = "MODIFY|" + fullPath;
                    PendingFileChange pending;
                    if (!_pendingFileEvents.TryGetValue(key, out pending))
                    {
                        pending = new PendingFileChange
                        {
                            EventType = eventType,
                            Action = action,
                            FullPath = fullPath,
                            OldPath = null,
                            ItemKind = itemKind,
                            FirstSeenUtc = now,
                            LastSeenUtc = now,
                            WasKnownBefore = wasKnownBefore
                        };
                        _pendingFileEvents[key] = pending;
                    }
                    else
                    {
                        pending.LastSeenUtc = now;
                        if (pending.ItemKind == "UNKNOWN" && itemKind != "UNKNOWN")
                            pending.ItemKind = itemKind;
                    }
                    return;
                }

                if (eventType == "FILE_DELETED")
                {
                    KnownFileSystemItem known;
                    if (_knownItems.TryGetValue(fullPath, out known) && known != null)
                        itemKind = known.Kind;

                    PendingFileChange created;
                    if (_pendingFileEvents.TryGetValue("CREATE|" + fullPath, out created) &&
                        !created.WasKnownBefore)
                    {
                        // Short-lived temp artifact: CREATE followed almost immediately
                        // by DELETE before the logical CREATE was emitted.
                        _pendingFileEvents.Remove("CREATE|" + fullPath);
                        _pendingFileEvents.Remove("MODIFY|" + fullPath);
                        _knownItems.Remove(fullPath);
                        return;
                    }

                    _pendingFileEvents.Remove("MODIFY|" + fullPath);
                    _knownItems.Remove(fullPath);
                }

                if (eventType == "FILE_RENAMED")
                {
                    KnownFileSystemItem oldKnown;
                    if (!String.IsNullOrWhiteSpace(oldPath) &&
                        _knownItems.TryGetValue(oldPath, out oldKnown) &&
                        oldKnown != null &&
                        itemKind == "UNKNOWN")
                        itemKind = oldKnown.Kind;

                    if (!String.IsNullOrWhiteSpace(oldPath))
                    {
                        _pendingFileEvents.Remove("CREATE|" + oldPath);
                        _pendingFileEvents.Remove("MODIFY|" + oldPath);
                        _knownItems.Remove(oldPath);
                    }

                    RememberKnownItemLocked(fullPath, itemKind);
                }
            }

            // Rename and delete are already logical high-level events from
            // FileSystemWatcher. Emit them once, outside the callback lock.
            EmitFileActivity(eventType, action, fullPath, oldPath, itemKind, now);
        }

        private void FlushPendingFileEvents(object state)
        {
            List<PendingFileChange> ready = new List<PendingFileChange>();
            DateTime now = DateTime.UtcNow;

            lock (_fileEventSync)
            {
                List<string> keys = new List<string>();
                foreach (KeyValuePair<string, PendingFileChange> item in _pendingFileEvents)
                {
                    PendingFileChange pending = item.Value;
                    double quietMs = pending.EventType == "FILE_MODIFIED" ? 2000.0 : 1000.0;
                    if ((now - pending.LastSeenUtc).TotalMilliseconds >= quietMs)
                    {
                        ready.Add(pending);
                        keys.Add(item.Key);
                    }
                }

                foreach (string key in keys) _pendingFileEvents.Remove(key);
            }

            foreach (PendingFileChange pending in ready)
            {
                if (pending.EventType == "FILE_CREATED")
                {
                    // If it vanished before the debounce window ended, it was a
                    // transient artifact and is intentionally not preserved.
                    if (!File.Exists(pending.FullPath) && !Directory.Exists(pending.FullPath))
                        continue;
                    pending.ItemKind = DetermineItemKind(pending.FullPath);
                }

                EmitFileActivity(
                    pending.EventType,
                    pending.Action,
                    pending.FullPath,
                    pending.OldPath,
                    pending.ItemKind,
                    pending.LastSeenUtc);
            }
        }

        private void EmitFileActivity(
            string eventType,
            string action,
            string fullPath,
            string oldPath,
            string itemKind,
            DateTime observedUtc)
        {
            if (String.IsNullOrWhiteSpace(fullPath)) return;
            if (ShouldIgnorePath(fullPath) && (String.IsNullOrWhiteSpace(oldPath) || ShouldIgnorePath(oldPath))) return;

            try
            {
                CollectorConfig cfg = ConfigStore.Load();
                string fileName = SafeGetFileName(fullPath);
                Dictionary<string, object> normalized = new Dictionary<string, object>
                {
                    { "event_id", "FSWATCH" },
                    { "sensor", "FileSystemWatcher" },
                    { "change_type", eventType },
                    { "file_name", fileName },
                    { "path", fullPath },
                    { "object_name", fullPath },
                    { "ObjectName", fullPath },
                    { "object_kind", String.IsNullOrWhiteSpace(itemKind) ? "UNKNOWN" : itemKind },
                    { "actor_proven", false },
                    { "attribution", "OBSERVED_PATH_ACTIVITY" },
                    { "forensic_strength", "SUPPLEMENTAL" },
                    { "evidence_source", "windows-filesystem-watcher-balanced" },
                    { "user_attribution", false }
                };

                if (eventType == "FILE_RENAMED" && !String.IsNullOrWhiteSpace(oldPath))
                {
                    normalized["old_name"] = SafeGetFileName(oldPath);
                    normalized["old_path"] = oldPath;
                    normalized["old_object_name"] = oldPath;
                    normalized["new_name"] = fileName;
                    normalized["new_path"] = fullPath;
                    normalized["display_change"] = SafeGetFileName(oldPath) + " \u2192 " + fileName;
                }

                string raw = new JavaScriptSerializer().Serialize(normalized);
                Dictionary<string, object> payload = new Dictionary<string, object>
                {
                    { "source_uuid", cfg.SourceUuid },
                    { "event_uuid", Guid.NewGuid().ToString() },
                    { "event_type", eventType },
                    { "category", "FILE_SYSTEM" },
                    { "severity", eventType == "FILE_DELETED" ? "MEDIUM" : "LOW" },
                    { "action", action },
                    { "original_timestamp", observedUtc.ToString("o") },
                    { "hostname", Environment.MachineName },
                    { "raw_event", raw },
                    { "normalized_data", normalized },
                    { "parser_name", "windows-filesystem-watcher" },
                    { "parser_version", "1.4.5" }
                };

                EvidenceSpool.QueueForDelivery(cfg, payload);
            }
            catch (Exception ex)
            {
                ConfigStore.Log("File activity preservation warning: " + ex.Message);
            }
        }

        private void HandleWatcherError(FileSystemWatcher watcher, string root, ErrorEventArgs e)
        {
            string message = e.GetException() == null
                ? "Unknown FileSystemWatcher error"
                : e.GetException().GetType().Name + ": " + e.GetException().Message;

            ConfigStore.Log("File monitor overflow/error for " + root + ": " + message);

            bool report = false;
            lock (_fileEventSync)
            {
                DateTime now = DateTime.UtcNow;
                DateTime previous;
                if (!_lastOverflowByRoot.TryGetValue(root, out previous) ||
                    (now - previous).TotalSeconds >= 60)
                {
                    _lastOverflowByRoot[root] = now;
                    report = true;
                }
            }

            if (report)
            {
                try
                {
                    CollectorConfig cfg = ConfigStore.Load();
                    SendOperationalEvent(
                        cfg,
                        "FILE_MONITOR_OVERFLOW",
                        "WatchRoot=" + root + "; LostOrUncertainEvents=true; Error=" + message,
                        "MEDIUM");
                }
                catch { }
            }

            // Best-effort watcher re-arm. We explicitly report uncertainty rather
            // than pretending events lost during overflow can be reconstructed.
            try
            {
                watcher.EnableRaisingEvents = false;
                watcher.EnableRaisingEvents = true;
            }
            catch (Exception ex)
            {
                ConfigStore.Log("Watcher re-arm failed for " + root + ": " + ex.Message);
            }
        }

        private bool IsMonitoredPath(string path)
        {
            if (String.IsNullOrWhiteSpace(path)) return false;
            foreach (string root in _monitoredRoots)
            {
                if (IsPathInside(path, root)) return true;
            }
            return false;
        }

        private bool ShouldIgnorePath(string path)
        {
            if (String.IsNullOrWhiteSpace(path)) return true;
            if (IsPathInside(path, ConfigStore.Root)) return true;

            string installRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "Digital Black Box Collector");
            if (IsPathInside(path, installRoot)) return true;

            string windowsRoot = Environment.GetEnvironmentVariable("WINDIR");
            if (!String.IsNullOrWhiteSpace(windowsRoot) && IsPathInside(path, windowsRoot))
                return true;

            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (!String.IsNullOrWhiteSpace(programFiles) && IsPathInside(path, programFiles))
                return true;

            string programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            if (!String.IsNullOrWhiteSpace(programFilesX86) && IsPathInside(path, programFilesX86))
                return true;

            string commonData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (!String.IsNullOrWhiteSpace(commonData) && IsPathInside(path, commonData))
                return true;

            string normalized = path.Replace('/', '\\');
            string[] noisySegments = new string[]
            {
                "\\AppData\\", "\\Temp\\", "\\Cache\\", "\\Caches\\",
                "\\Code Cache\\", "\\GPUCache\\", "\\INetCache\\",
                "\\Packages\\", "\\Microsoft\\Windows\\Recent\\"
            };
            foreach (string segment in noisySegments)
            {
                if (normalized.IndexOf(segment, StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }

            try
            {
                string driveRoot = Path.GetPathRoot(Path.GetFullPath(path));
                if (!String.IsNullOrWhiteSpace(driveRoot))
                {
                    if (IsPathInside(path, Path.Combine(driveRoot, "$Recycle.Bin"))) return true;
                    if (IsPathInside(path, Path.Combine(driveRoot, "System Volume Information"))) return true;
                }
            }
            catch { }

            return IsTransientFileName(path);
        }

        private static bool IsTransientFileName(string path)
        {
            try
            {
                string name = Path.GetFileName(path);
                if (String.IsNullOrWhiteSpace(name)) return false;

                if (name.StartsWith("~$", StringComparison.OrdinalIgnoreCase)) return true;
                if (name.StartsWith("~WRL", StringComparison.OrdinalIgnoreCase)) return true;

                string extension = Path.GetExtension(name);
                string[] transientExtensions = new string[]
                {
                    ".tmp", ".temp", ".crdownload", ".partial", ".part",
                    ".swp", ".swo"
                };
                return transientExtensions.Any(delegate(string item)
                {
                    return extension.Equals(item, StringComparison.OrdinalIgnoreCase);
                });
            }
            catch { return false; }
        }

        private string DetermineItemKind(string path)
        {
            try
            {
                if (File.Exists(path)) return "FILE";
                if (Directory.Exists(path)) return "DIRECTORY";
            }
            catch { }

            lock (_fileEventSync)
            {
                KnownFileSystemItem known;
                if (_knownItems.TryGetValue(path, out known) && known != null &&
                    !String.IsNullOrWhiteSpace(known.Kind))
                    return known.Kind;
            }
            return "UNKNOWN";
        }

        private void RememberKnownItem(string path, string kind)
        {
            lock (_fileEventSync)
                RememberKnownItemLocked(path, kind);
        }

        private void RememberKnownItemLocked(string path, string kind)
        {
            if (String.IsNullOrWhiteSpace(path)) return;
            if (_knownItems.Count >= MaxKnownItems && !_knownItems.ContainsKey(path)) return;

            _knownItems[path] = new KnownFileSystemItem
            {
                Kind = String.IsNullOrWhiteSpace(kind) ? "UNKNOWN" : kind,
                LastSeenUtc = DateTime.UtcNow
            };
        }

        private static string SafeGetFileName(string path)
        {
            try
            {
                string value = Path.GetFileName(path);
                return String.IsNullOrWhiteSpace(value) ? path : value;
            }
            catch { return path; }
        }

        private static bool IsPathInside(string path, string root)
        {
            if (String.IsNullOrWhiteSpace(path) || String.IsNullOrWhiteSpace(root)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                string fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (String.Equals(fullPath, fullRoot, StringComparison.OrdinalIgnoreCase)) return true;
                string prefix = fullRoot + Path.DirectorySeparatorChar;
                return fullPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return path.StartsWith(root, StringComparison.OrdinalIgnoreCase);
            }
        }

        private void SendOperationalEvent(CollectorConfig cfg, string eventType, string message, string severity)
        {
            Dictionary<string, object> normalized = new Dictionary<string, object>
            {
                { "event_id", "AGENT" },
                { "sensor", "DigitalBlackBoxCollector" },
                { "message", message }
            };
            Dictionary<string, object> payload = new Dictionary<string, object>
            {
                { "source_uuid", cfg.SourceUuid },
                { "event_uuid", Guid.NewGuid().ToString() },
                { "event_type", eventType },
                { "category", "COLLECTOR_HEALTH" },
                { "severity", severity },
                { "action", "OBSERVE" },
                { "original_timestamp", DateTime.UtcNow.ToString("o") },
                { "hostname", Environment.MachineName },
                { "raw_event", message },
                { "normalized_data", normalized },
                { "parser_name", "windows-agent-health" },
                { "parser_version", "1.4.5" }
            };
            EvidenceSpool.QueueForDelivery(cfg, payload);
        }

        private static Dictionary<string, string> ExtractEventData(string xml)
        {
            Dictionary<string, string> result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            XmlDocument doc = new XmlDocument();
            doc.LoadXml(xml);
            XmlNamespaceManager ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("e", "http://schemas.microsoft.com/win/2004/08/events/event");
            XmlNodeList nodes = doc.SelectNodes("//e:EventData/e:Data", ns);
            if (nodes != null)
            {
                foreach (XmlNode node in nodes)
                {
                    string name = null;
                    if (node.Attributes != null)
                    {
                        XmlAttribute attribute = node.Attributes["Name"];
                        if (attribute != null) name = attribute.Value;
                    }
                    if (!String.IsNullOrWhiteSpace(name)) result[name] = node.InnerText ?? "";
                }
            }
            return result;
        }

        private static string First(Dictionary<string, string> fields, params string[] names)
        {
            foreach (string name in names)
            {
                string value;
                if (fields.TryGetValue(name, out value) && !String.IsNullOrWhiteSpace(value) && value != "-") return value;
            }
            return null;
        }

        private static object EmptyToNull(string value)
        {
            return String.IsNullOrWhiteSpace(value) || value == "-" ? null : (object)value;
        }

        private static object ToPort(string value)
        {
            int port;
            if (Int32.TryParse(value, out port) && port >= 0 && port <= 65535) return port;
            return null;
        }

        private static Guid DeterministicGuid(string text)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(text));
                byte[] bytes = new byte[16];
                Array.Copy(hash, bytes, 16);
                return new Guid(bytes);
            }
        }
    }

    public static class Program
    {
        public static int Main(string[] args)
        {
            try
            {
                if (args.Length >= 3 && args[0].Equals("--enroll", StringComparison.OrdinalIgnoreCase))
                {
                    Enrollment.Run(args[1], args[2]);
                    return 0;
                }
                if (args.Length >= 1 && args[0].Equals("--console", StringComparison.OrdinalIgnoreCase))
                {
                    new WindowsCollectorService().RunConsole();
                    return 0;
                }
                ServiceBase.Run(new WindowsCollectorService());
                return 0;
            }
            catch (Exception ex)
            {
                ConfigStore.Log("FATAL " + ex);
                Console.Error.WriteLine(ex.Message);
                return 1;
            }
        }
    }
}
