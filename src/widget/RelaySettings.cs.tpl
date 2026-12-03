using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;

namespace TailRouteWidget
{
    internal enum RelayState { Unknown, Enabled, Disabled, Enabling, Disabling, Error, Degraded, Selecting, Compatible, WaitingChannel }

    internal sealed class RelaySnapshot
    {
        public RelayState State { get; private set; }
        public bool? Enabled { get; private set; }
        public string Message { get; private set; }
        public bool IsBusy { get { return State == RelayState.Enabling || State == RelayState.Disabling; } }
        public bool CanToggle { get { return Enabled.HasValue && !IsBusy && State != RelayState.Unknown; } }

        internal RelaySnapshot(RelayState state, bool? enabled, string message)
        {
            State = state;
            Enabled = enabled;
            Message = RelaySettings.CleanMessage(message);
        }

        public static RelaySnapshot Unknown(string message)
        {
            return new RelaySnapshot(RelayState.Unknown, null, message);
        }

        public static RelaySnapshot Switching(bool enable)
        {
            return new RelaySnapshot(enable ? RelayState.Enabling : RelayState.Disabling, !enable, null);
        }
    }

    internal static class RelaySettings
    {
        private const string DirectoryPath = @"C:\ProgramData\TailRoute";
        private const string EnableTask = "TailRoute-Isolated-Relay-Enable";
        private const string DisableTask = "TailRoute-Isolated-Relay-Disable";
        private const int MaximumJsonLength = 65536;

        public static RelaySnapshot Read()
        {
            try
            {
                string path = Path.Combine(DirectoryPath, "switch-state.json");
                // A present but unreadable/invalid switch state must not fall back to an old status.
                RelaySnapshot state;
                try { state = Parse(ReadSmallFile(path)); }
                catch (FileNotFoundException)
                {
                    state = ParseLegacy(ReadSmallFile(Path.Combine(DirectoryPath, "install-state.json")),
                        ReadSmallFile(Path.Combine(DirectoryPath, "status.json")));
                }
                if (state.State != RelayState.Enabled) return state;
                try
                {
                    string statusPath = Path.Combine(DirectoryPath, "status.json");
                    string workerJson = ReadSmallFile(statusPath);
                    RelaySnapshot health = AssessWorkerHealth(state, workerJson, File.GetLastWriteTimeUtc(statusPath), DateTime.UtcNow);
                    RelaySnapshot isolated = AssessIsolationMode(health, ReadOptional("route-manager-status.json"), ReadOptional("strict-pair-status.json"),
                        workerJson, DateTimeOffset.UtcNow, ReadOptional("route-settings.json"), ReadOptional("install-state.json"));
                    return AssessEnableOptimization(isolated, workerJson, ReadOptional("optimize.request.json"));
                }
                catch { return Degraded("加速开关仍开启，但暂时无法读取线路健康状态，尚未确认加速。可点击关闭。"); }
            }
            catch
            {
                return RelaySnapshot.Unknown("暂时无法读取后台状态，请稍后重试。");
            }
        }

        internal static RelaySnapshot Parse(string json)
        {
            try
            {
                Dictionary<string, object> data = Deserialize(json);
                object rawState, rawEnabled, rawMessage;
                if (!data.TryGetValue("State", out rawState) || !(rawState is string) ||
                    !data.TryGetValue("Enabled", out rawEnabled) || !(rawEnabled is bool))
                    return RelaySnapshot.Unknown("后台状态格式暂不可用。");
                bool enabled = (bool)rawEnabled;
                string state = (string)rawState;
                string message = data.TryGetValue("Message", out rawMessage) ? rawMessage as string : null;
                if (state == "Enabled" && enabled) return new RelaySnapshot(RelayState.Enabled, true, message);
                if (state == "Disabled" && !enabled) return new RelaySnapshot(RelayState.Disabled, false, message);
                if (state == "Enabling") return new RelaySnapshot(RelayState.Enabling, enabled, message);
                if (state == "Disabling") return new RelaySnapshot(RelayState.Disabling, enabled, message);
                if (state == "Error") return new RelaySnapshot(RelayState.Error, enabled, message);
                return RelaySnapshot.Unknown("后台状态暂不可用。");
            }
            catch { return RelaySnapshot.Unknown("后台状态格式暂不可用。"); }
        }

        internal static RelaySnapshot ParseLegacy(string installationJson, string statusJson)
        {
            try
            {
                Dictionary<string, object> installation = Deserialize(installationJson);
                Dictionary<string, object> status = Deserialize(statusJson);
                object installState, workerState;
                if (installation.TryGetValue("Status", out installState) && Equals(installState, "Active") &&
                    status.TryGetValue("State", out workerState) && Equals(workerState, "Running"))
                    return new RelaySnapshot(RelayState.Enabled, true, null);
            }
            catch { }
            return RelaySnapshot.Unknown("后台尚未提供明确的开关状态。");
        }

        internal static RelaySnapshot AssessIsolationMode(RelaySnapshot state, string managerJson)
        { return AssessIsolationMode(state, managerJson, null, null, DateTimeOffset.UtcNow); }

        internal static RelaySnapshot AssessIsolationMode(RelaySnapshot state, string managerJson, string pairJson, string workerJson, DateTimeOffset now)
        { return AssessIsolationMode(state, managerJson, pairJson, workerJson, now, null, null); }
        private static string ReadOptional(string name)
        { try { return ReadSmallFile(Path.Combine(DirectoryPath, name)); } catch { return null; } }
        private static Dictionary<string, object> ParseOptional(string json)
        { try { return Deserialize(json); } catch { return null; } }
        internal static RelaySnapshot AssessIsolationMode(RelaySnapshot state, string managerJson, string pairJson, string workerJson,
            DateTimeOffset now, string desiredJson, string installationJson)
        {
            // A missing/legacy manager must not reinterpret the old switch protocol.
            // Actual worker failures take precedence over transport readiness.
            if ((state.State != RelayState.Enabled && state.State != RelayState.Selecting) || state.Enabled != true) return state;
            try
            {
                Dictionary<string, object> manager = ParseOptional(managerJson), installation = ParseOptional(installationJson);
                if (StrictPairInstalled(manager, installation))
                {
                    if (StrictPairRuntimeReady(manager, ParseOptional(pairJson), ParseOptional(workerJson), ParseOptional(desiredJson), installation, now, true)) return state;
                    if (Equals(Field(manager, "AuxiliaryIdentityNeedsRepair"), true))
                        return Degraded("辅助身份资料损坏，严格通道已暂停。请恢复已有身份备份；不要重新注册设备。可点击关闭。");
                    bool needsLogin = Equals(Field(manager, "AuxiliaryLoginRequired"), true);
                    return new RelaySnapshot(RelayState.WaitingChannel, true, needsLogin ?
                        "严格通道已安装，辅助身份需要重新登录。请打开“连接与流量”，点击重新登录既有辅助身份；当前尚未确认加速。可点击关闭。" :
                        "严格通道已安装，正在等待身份、目标路由及生效状态确认；当前尚未确认加速。仅涵盖本机主动访问目标的 TCP/UDP IPv4，反向原 IP 连接和 ICMP 不纳入。可点击关闭。");
                }
                if (state.State != RelayState.Enabled || !Equals(Field(manager, "SchemaVersion"), 1) ||
                    !Equals(Field(Child(manager, "Capabilities"), "StrictIsolation"), false) || !Equals(Field(manager, "StrictIsolationEnabled"), false)) return state;
                return new RelaySnapshot(RelayState.Compatible, true,
                    "兼容模式已开启，当前通过整个 Tailscale 服务代理加速，可能同时影响其他 Tailscale 设备的连接；严格设备隔离尚未生效。可点击关闭。 " + state.Message);
            }
            catch { return state; }
        }

        private static object Field(Dictionary<string, object> value, string key)
        { object result; return value != null && value.TryGetValue(key, out result) ? result : null; }
        private static Dictionary<string, object> Child(Dictionary<string, object> value, string key)
        { return Field(value, key) as Dictionary<string, object>; }
        private static bool Fresh(Dictionary<string, object> value, string key, DateTimeOffset now, double seconds, out double age)
        {
            DateTimeOffset time; age = Double.PositiveInfinity;
            if (!DateTimeOffset.TryParse(Field(value, key) as string, CultureInfo.InvariantCulture, DateTimeStyles.None, out time)) return false;
            age = (now - time).TotalSeconds; return age >= -2 && age <= seconds;
        }
        private static bool SameSession(object first, object second)
        {
            Guid a, b; string x = first as string, y = second as string;
            return x != null && y != null && (x.Length == 32 || x.Length == 36) && (y.Length == 32 || y.Length == 36) &&
                Guid.TryParse(x, out a) && Guid.TryParse(y, out b) && a != Guid.Empty && a == b;
        }
        internal static bool StrictPairInstalled(Dictionary<string, object> manager, Dictionary<string, object> installation)
        {
            return (Equals(Field(manager, "SchemaVersion"), 1) && Equals(Field(Child(manager, "Capabilities"), "StrictIsolation"), true)) ||
                (Equals(Field(installation, "Owner"), "TailRoute.Isolated.v1") &&
                 Equals(Field(installation, "InstallId"), "@@INSTALL_ID@@") && Equals(Field(installation, "PairStrictInstalled"), true));
        }
        internal static bool StrictPairRuntimeReady(Dictionary<string, object> manager, Dictionary<string, object> pair,
            Dictionary<string, object> worker, Dictionary<string, object> desired, Dictionary<string, object> installation, DateTimeOffset now, bool requireDesired)
        {
            // Public snapshots only. Pair lease/freshness is checked locally on
            // every refresh; a cached manager Applied flag alone grants nothing.
            try
            {
                double age, pairAge, lease;
                Dictionary<string, object> proof = Child(worker, "PairControlProof");
                if (!StrictPairInstalled(manager, installation) ||
                    !Equals(Field(pair, "SchemaVersion"), 1) || !Fresh(pair, "UpdatedUtc", now, 10, out pairAge) ||
                    !Equals(Field(pair, "State"), "Ready") || !Equals(Field(pair, "EnabledDesired"), true) ||
                    !Equals(Field(pair, "RouteInstalled"), true) || !Equals(Field(pair, "NativeDaemonRestored"), true)) return false;
                object rawLease = Field(pair, "RouteLeaseRemainingSeconds");
                if (!(rawLease is int || rawLease is long || rawLease is double || rawLease is decimal)) return false;
                lease = Convert.ToDouble(rawLease, CultureInfo.InvariantCulture);
                if (Double.IsNaN(lease) || Double.IsInfinity(lease) || lease <= 0 || lease > 31 || lease - Math.Max(0, pairAge) <= 2) return false;
                const string targetId = "@@TARGET_ID@@", auxId = "@@AUX_ID@@", targetIp = "@@TARGET_IP@@";
                if (!Equals(Field(pair, "TargetIP"), targetIp) || !Equals(Field(pair, "TargetNodeID"), targetId) || !Equals(Field(pair, "AuxStableNodeID"), auxId) ||
                    !SameSession(Field(pair, "AuxSessionId"), Field(proof, "SessionId"))) return false;
                object pairPid = Field(pair, "AuxPid"), proofPid = Field(proof, "Pid");
                if (!(pairPid is int || pairPid is long) || !(proofPid is int || proofPid is long) ||
                    Convert.ToInt64(pairPid) <= 0 || Convert.ToInt64(pairPid) != Convert.ToInt64(proofPid) ||
                    !Fresh(worker, "UpdatedUtc", now, 90, out age) || !Fresh(proof, "VerifiedUtc", now, 30, out age) ||
                    !Equals(Field(worker, "State"), "Running") || !Equals(Field(worker, "AccelerationState"), "Accelerated") ||
                    !Equals(Field(worker, "TailscaleRouteConfirmed"), true)) return false;
                if (requireDesired && (!Equals(Field(desired, "SchemaVersion"), 1) || !Equals(Field(desired, "TargetPeerIp"), targetIp) || !Equals(Field(desired, "TargetPeerId"), targetId))) return false;
                return true;
            }
            catch { return false; }
        }

        internal static RelaySnapshot AssessWorkerHealth(RelaySnapshot state, string workerJson,
            DateTime updatedUtc, DateTime nowUtc)
        {
            if (state.State != RelayState.Enabled) return state;
            if ((nowUtc - updatedUtc).TotalSeconds > 90)
                return Degraded("加速开关仍开启，但线路健康状态已超过 90 秒未更新，尚未确认加速。可点击关闭。");
            try
            {
                Dictionary<string, object> worker = Deserialize(workerJson);
                object workerState, acceleration, selected;
                bool running = worker.TryGetValue("State", out workerState) && Equals(workerState, "Running");
                if (worker.TryGetValue("AccelerationState", out acceleration))
                {
                    if (running && Equals(acceleration, "Accelerated"))
                        return new RelaySnapshot(RelayState.Enabled, true, OptimizationSummary(worker, state.Message));
                    if (Equals(acceleration, "DirectFallback"))
                        return Degraded("加速开关仍开启，但当前使用普通直连线路，未获得香港线路加速。可点击关闭。");
                    bool waitingForRoute = Equals(acceleration, "WaitingForTailscaleRoute");
                    if (Equals(acceleration, "WaitingForHealthyProxy") || waitingForRoute)
                    {
                        object epochValue, lastError;
                        DateTimeOffset epoch;
                        if (running && worker.TryGetValue("HealthEpochUtc", out epochValue) &&
                            DateTimeOffset.TryParse(epochValue as string, CultureInfo.InvariantCulture,
                                DateTimeStyles.None, out epoch) &&
                            (nowUtc - epoch.UtcDateTime).TotalSeconds >= 0 &&
                            (nowUtc - epoch.UtcDateTime).TotalSeconds <= 90 &&
                            (!worker.TryGetValue("LastError", out lastError) ||
                                lastError == null || Equals(lastError, "")))
                            return new RelaySnapshot(RelayState.Selecting, true,
                                waitingForRoute ?
                                "加速开关已开启，正在将 Tailscale 连接切换到香港中继；完成后自动加速，无需反复开关。当前中继尚未生效，也可点击关闭。" :
                                "加速开关已开启，正在测速并选择香港线路；完成后自动加速，无需反复开关。当前尚未确认加速，也可点击关闭。");
                        return Degraded(waitingForRoute ?
                            "加速开关仍开启，但香港中继尚未生效；后台会继续尝试恢复，当前未确认加速。可点击关闭。" :
                            "加速开关仍开启，尚未找到健康的香港线路；后台会继续尝试恢复，当前未确认加速。可点击关闭。");
                    }
                    return Degraded("加速开关仍开启，但香港线路暂不可用，当前尚未确认加速。可点击关闭。");
                }
                string selectedProxy = worker.TryGetValue("SelectedProxy", out selected) ? selected as string : null;
                if (running && !String.IsNullOrWhiteSpace(selectedProxy) &&
                    !String.Equals(selectedProxy.Trim(), "DIRECT", StringComparison.OrdinalIgnoreCase))
                    return state;
                return Degraded("加速开关仍开启，但后台未确认香港线路，可能正在使用普通线路或恢复连接。可点击关闭。");
            }
            catch { return Degraded("加速开关仍开启，但线路健康状态暂不可用，尚未确认加速。可点击关闭。"); }
        }

        private static RelaySnapshot Degraded(string message)
        {
            return new RelaySnapshot(RelayState.Degraded, true, message);
        }

        internal static RelaySnapshot AssessEnableOptimization(RelaySnapshot state, string workerJson, string requestJson)
        {
            if (state.State != RelayState.Enabled || state.Enabled != true) return state;
            Dictionary<string, object> request = ParseOptional(requestJson), worker = ParseOptional(workerJson);
            string requestId = Field(request, "RequestId") as string;
            bool completed = Equals(Field(request, "Reason"), "UserEnabled") &&
                SameSession(requestId, Field(worker, "DownloadRouteCompletedOptimizeRequestId")) &&
                Equals(Field(worker, "DownloadRouteEnableOptimizationState"), "Completed");
            if (completed)
            {
                string result = Equals(Field(worker, "DownloadRouteEnableOptimizationChanged"), true) ?
                    "本轮测速比较已完成，已切换并确认更快路线。" : "本轮测速比较已完成，保留当前路线。";
                return new RelaySnapshot(RelayState.Enabled, true, result + " " + state.Message);
            }
            string phase = Field(worker, "DownloadRouteProbeState") as string;
            string progress = phase == "WaitingForIdle" ? "等待连续 60 秒业务空闲后测速" :
                phase == "Measuring" ? "正在进行实际下载比较" :
                Equals(Field(worker, "DownloadRouteEnableOptimizationState"), "Applying") ? "正在应用并确认测速结果" :
                Equals(Field(worker, "DownloadRouteEnableOptimizationState"), "Retrying") ? "上次比较未完成，等待重试" : "等待本次测速比较";
            return new RelaySnapshot(RelayState.Selecting, true, "通道已连通；本次线路优化尚未完成：" + progress + "。可点击关闭。");
        }

        private static string OptimizationSummary(Dictionary<string, object> worker, string fallback)
        {
            object raw;
            if (worker.TryGetValue("DownloadRouteRequestedEnabled", out raw) && raw is bool && !(bool)raw)
                return fallback;
            string phase = worker.TryGetValue("DownloadRouteProbeState", out raw) ? raw as string : "";
            string text = phase == "WaitingForIdle" ? "新一轮下载测速已排队，等待空闲后自动执行。" :
                phase == "Measuring" ? "正在后台比较实际下载速度，当前加速仍开启。" :
                phase == "BudgetDeferred" ? "本日测速流量额度已用完，后续会自动继续。" : "后台会按实际下载速度分批优化路线。";
            int count, visited;
            if (worker.TryGetValue("DownloadRoutePoolCount", out raw) && Int32.TryParse(Convert.ToString(raw), out count) && count > 0)
            {
                visited = 0;
                if (worker.TryGetValue("DownloadRoutePoolVisitedCount", out raw)) Int32.TryParse(Convert.ToString(raw), out visited);
                text += " 本轮进度 " + Math.Max(0, Math.Min(visited, count)) + " / " + count + " 个节点。";
            }
            string selected = worker.TryGetValue("SelectedProxy", out raw) ? raw as string : null;
            if (!String.IsNullOrWhiteSpace(selected))
            {
                selected = CleanMessage(selected);
                text += " 当前路线：" + selected.Substring(0, Math.Min(80, selected.Length));
            }
            return text;
        }

        public static void RequestToggle(bool enable)
        {
            object service = null, folder = null, task = null, running = null;
            try
            {
                Type scheduler = Type.GetTypeFromProgID("Schedule.Service", true);
                service = Activator.CreateInstance(scheduler);
                ((dynamic)service).Connect();
                folder = ((dynamic)service).GetFolder(@"\");
                task = ((dynamic)folder).GetTask(enable ? EnableTask : DisableTask);
                running = ((dynamic)task).Run(null);
            }
            catch (Exception error)
            {
                throw new InvalidOperationException("无法启动后台开关任务（0x" + error.HResult.ToString("X8") +
                    "）。请检查设备路线优化组件是否已安装并授予当前用户运行权限。");
            }
            finally
            {
                Release(running); Release(task); Release(folder); Release(service);
            }
        }

        internal static string CleanMessage(string message)
        {
            if (String.IsNullOrWhiteSpace(message)) return null;
            StringBuilder text = new StringBuilder();
            foreach (char value in message)
            {
                if (!Char.IsControl(value)) text.Append(value);
                if (text.Length == 200) break;
            }
            return text.ToString().Trim();
        }

        private static Dictionary<string, object> Deserialize(string json)
        {
            JavaScriptSerializer serializer = new JavaScriptSerializer { MaxJsonLength = MaximumJsonLength };
            Dictionary<string, object> data = serializer.DeserializeObject(json) as Dictionary<string, object>;
            if (data == null) throw new FormatException("Invalid relay state");
            return data;
        }

        private static string ReadSmallFile(string path)
        {
            using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (stream.Length > MaximumJsonLength) throw new IOException("Relay state is too large");
                using (StreamReader reader = new StreamReader(stream, Encoding.UTF8, true))
                {
                    char[] buffer = new char[MaximumJsonLength + 1];
                    int count = 0, read;
                    while (count < buffer.Length && (read = reader.Read(buffer, count, buffer.Length - count)) != 0)
                        count += read;
                    if (count > MaximumJsonLength) throw new IOException("Relay state is too large");
                    return new string(buffer, 0, count);
                }
            }
        }

        private static void Release(object value)
        {
            if (value != null && Marshal.IsComObject(value)) Marshal.FinalReleaseComObject(value);
        }
    }
}
