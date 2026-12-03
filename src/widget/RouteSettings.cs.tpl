using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace TailRouteWidget
{
    internal sealed class RoutePeer
    {
        public string Id, Name, Ip;
        public bool? Online;
        public override string ToString() { return Name + "  ·  " + Ip + (Online == true ? "  在线" : Online == false ? "  离线" : "  状态未知"); }
    }
    internal sealed class RouteUsageChoice
    {
        public string Id, Label;
        public Dictionary<string, object> Data;
        public override string ToString() { return Label; }
    }

    internal static class RouteSettings
    {
        private const string Root = @"C:\ProgramData\TailRoute";
        private const string Inbox = @"C:\ProgramData\TailRouteInbox";
        private const string ConfigureTask = "TailRoute-Relay-Configure";
        private const string ConfigureFile = "route-settings.request.json";
        private const int MaxJson = 262144;
        internal const long MiB = 1048576;
        private static readonly Brush Muted = new SolidColorBrush(Color.FromRgb(175, 186, 202));
        private static readonly Brush Warning = new SolidColorBrush(Color.FromRgb(255, 201, 145));

        internal static Dictionary<string, object> Map(object value) { return value as Dictionary<string, object>; }
        internal static object Get(Dictionary<string, object> value, string key)
        { object result; return value != null && value.TryGetValue(key, out result) ? result : null; }
        internal static string Text(Dictionary<string, object> value, string key)
        { return Get(value, key) as string; }
        internal static bool? Flag(Dictionary<string, object> value, string key)
        { object raw = Get(value, key); return raw is bool ? (bool?)raw : null; }
        internal static long? Bytes(object value)
        {
            if (!(value is int || value is long || value is decimal || value is double)) return null;
            try { decimal number = Convert.ToDecimal(value, CultureInfo.InvariantCulture); return number >= 0 && number <= Int64.MaxValue && number == Decimal.Truncate(number) ? (long?)number : null; }
            catch { return null; }
        }
        internal static string Quantity(object value)
        {
            long? bytes = Bytes(value); if (!bytes.HasValue) return "尚未记录";
            double n = bytes.Value; string[] units = { "B", "KiB", "MiB", "GiB", "TiB" }; int i = 0;
            while (n >= 1024 && i < units.Length - 1) { n /= 1024; i++; }
            return n.ToString(i == 0 ? "0" : "0.##", CultureInfo.InvariantCulture) + " " + units[i];
        }
        internal static string Updated(object value)
        {
            DateTimeOffset date;
            return value is string && DateTimeOffset.TryParse((string)value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out date)
                ? date.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : "更新时间未知";
        }
        internal static string Safe(string value, string missing)
        { return String.IsNullOrWhiteSpace(value) ? missing : RelaySettings.CleanMessage(value); }
        internal static bool ValidPeerIp(string value)
        {
            IPAddress ip; if (!IPAddress.TryParse(value, out ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
            byte[] bytes = ip.GetAddressBytes(); return bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127 && ip.ToString() == value;
        }
        internal static bool ValidPeerId(string value)
        { return !String.IsNullOrEmpty(value) && value.Length <= 128 && value.All(c => c <= 127 && (Char.IsLetterOrDigit(c) || c == '-' || c == '_' || c == ':')); }
        internal static bool TryBudget(string value, int maximum, out long bytes)
        {
            int count; bytes = 0;
            if (!Int32.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out count) || count < 0 || count > maximum) return false;
            bytes = (long)count * MiB; return true;
        }
        internal static Dictionary<string, object> Parse(string json)
        {
            try { return json != null && json.Length <= MaxJson ? new JavaScriptSerializer { MaxJsonLength = MaxJson, RecursionLimit = 32 }.DeserializeObject(json) as Dictionary<string, object> : null; }
            catch { return null; }
        }
        internal static Dictionary<string, object> Read(string file)
        {
            if (file != "route-manager-status.json" && file != "route-config-result.json" && file != "usage-status.json" && file != "strict-pair-status.json" && file != "status.json" && file != "route-settings.json" && file != "install-state.json") return null;
            try
            {
                string path = Path.Combine(Root, file);
                if ((File.GetAttributes(Root) & FileAttributes.ReparsePoint) != 0 || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return null;
                using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (stream.Length > MaxJson) return null;
                    using (StreamReader reader = new StreamReader(stream, Encoding.UTF8, true))
                    { char[] buffer = new char[MaxJson + 1]; int count = reader.ReadBlock(buffer, 0, buffer.Length); return count <= MaxJson ? Parse(new string(buffer, 0, count)) : null; }
                }
            }
            catch { return null; }
        }
        internal static Dictionary<string, object> SelectConfigurationResult(Dictionary<string, object> receipt,
            Dictionary<string, object> manager, string requestId)
        {
            object schema = Get(receipt, "SchemaVersion");
            if (schema is int && (int)schema == 1 && Text(receipt, "Operation") == "Configure" &&
                Text(receipt, "RequestId") == requestId &&
                (Text(receipt, "State") == "PendingIsolation" || Text(receipt, "State") == "Error")) return receipt;
            return Text(manager, "RequestId") == requestId ? manager : null;
        }
        private static Dictionary<string, object> ReadConfigurationResult(string requestId)
        { return SelectConfigurationResult(Read("route-config-result.json"), Read("route-manager-status.json"), requestId); }
        internal static List<RoutePeer> Peers(Dictionary<string, object> data)
        {
            List<RoutePeer> peers = new List<RoutePeer>(); HashSet<string> ids = new HashSet<string>(StringComparer.Ordinal);
            object[] rows = Get(data, "Peers") as object[]; if (rows == null) return peers;
            string selfIp = Text(Map(Get(data, "Self")), "TailscaleIp");
            foreach (object item in rows.Take(1024))
            {
                Dictionary<string, object> row = Map(item); string id = Text(row, "Id") ?? Text(row, "ID"); string ip = Text(row, "TailscaleIp");
                if (!ValidPeerId(id) || !ValidPeerIp(ip) || ip == selfIp || !ids.Add(id)) continue;
                peers.Add(new RoutePeer { Id = id, Ip = ip, Name = Safe(Text(row, "Name"), "未命名设备"), Online = Flag(row, "Online") });
            }
            return peers.OrderBy(p => p.Name, StringComparer.Ordinal).ToList();
        }
        internal static Dictionary<string, object> ConvertTailscalePeers(Dictionary<string, object> data)
        {
            Dictionary<string, object> result = new Dictionary<string, object>(); Dictionary<string, object> self = Map(Get(data, "Self"));
            Func<Dictionary<string, object>, string> firstIp = row => (Get(row, "TailscaleIPs") as object[] ?? new object[0]).OfType<string>().FirstOrDefault(ValidPeerIp);
            result["Self"] = new Dictionary<string, object> { { "Name", Text(self, "HostName") ?? Environment.MachineName }, { "TailscaleIp", firstIp(self) } };
            List<object> rows = new List<object>(); Dictionary<string, object> map = Map(Get(data, "Peer"));
            if (map != null) foreach (object value in map.Values.Take(1024))
            {
                Dictionary<string, object> row = Map(value);
                rows.Add(new Dictionary<string, object> { { "Id", Text(row, "ID") }, { "Name", Text(row, "HostName") ?? Text(row, "DNSName") }, { "TailscaleIp", firstIp(row) }, { "Online", Get(row, "Online") } });
            }
            result["Peers"] = rows.ToArray(); return result;
        }
        private static Dictionary<string, object> ReadLocalPeers()
        {
            try
            {
                ProcessStartInfo start = new ProcessStartInfo(@"C:\Program Files\Tailscale\tailscale.exe", "status --json") {
                    UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden,
                    RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
                };
                foreach (string key in new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY" }) start.EnvironmentVariables.Remove(key);
                using (Process process = new Process { StartInfo = start })
                {
                    if (!process.Start()) return null;
                    Task<string> output = ReadBoundedOutput(process.StandardOutput); Task errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null);
                    if (!process.WaitForExit(4000)) { try { process.Kill(); } catch { } return null; }
                    if (process.ExitCode != 0 || !output.Wait(500) || output.Result.Length > MaxJson) return null;
                    return ConvertTailscalePeers(Parse(output.Result));
                }
            }
            catch { return null; }
        }
        private static async Task<string> ReadBoundedOutput(StreamReader reader)
        {
            StringBuilder output = new StringBuilder(); char[] buffer = new char[2048];
            try { int count; while ((count = await reader.ReadAsync(buffer, 0, buffer.Length)) > 0) { if (output.Length <= MaxJson) output.Append(buffer, 0, Math.Min(count, MaxJson + 1 - output.Length)); } }
            catch { return new string(' ', MaxJson + 1); }
            return output.ToString();
        }
        internal static bool FreshManager(Dictionary<string, object> data, DateTimeOffset now)
        {
            DateTimeOffset updated;
            return DateTimeOffset.TryParse(Text(data, "UpdatedUtc"), CultureInfo.InvariantCulture, DateTimeStyles.None, out updated) && updated <= now.AddSeconds(5) && (now - updated).TotalSeconds <= 120;
        }
        internal static string IsolationText(Dictionary<string, object> data, DateTimeOffset now)
        { return IsolationText(data, null, null, now); }
        internal static string IsolationText(Dictionary<string, object> data, Dictionary<string, object> pair, Dictionary<string, object> worker, DateTimeOffset now)
        { return IsolationText(data, pair, worker, null, null, now); }
        internal static string IsolationText(Dictionary<string, object> data, Dictionary<string, object> pair, Dictionary<string, object> worker,
            Dictionary<string, object> desired, Dictionary<string, object> installation, DateTimeOffset now)
        {
            bool? installed = Flag(Map(Get(data, "Capabilities")), "StrictIsolation");
            if (RelaySettings.StrictPairInstalled(data, installation))
            {
                if (RelaySettings.StrictPairRuntimeReady(data, pair, worker, desired, installation, now, true)) return "已启用严格设备隔离";
                if (Flag(data, "AuxiliaryIdentityNeedsRepair") == true) return "辅助身份资料损坏，严格通道已暂停";
                return "严格通道已安装，尚未启用当前目标；等待通道确认";
            }
            if (installed == false) return "兼容模式：可能影响其他 Tailscale 设备；严格设备隔离尚未安装";
            if (Flag(data, "Applied") == false || Text(data, "State") == "PendingIsolation") return "设置已保存，尚未启用严格设备隔离";
            return "尚未启用严格设备隔离";
        }
        internal static string DescribeActiveConfiguration(Dictionary<string, object> data, DateTimeOffset now)
        { return DescribeActiveConfiguration(data, null, null, now); }
        internal static string DescribeActiveConfiguration(Dictionary<string, object> data, Dictionary<string, object> pair, Dictionary<string, object> worker, DateTimeOffset now)
        { return DescribeActiveConfiguration(data, pair, worker, null, null, now); }
        internal static string DescribeActiveConfiguration(Dictionary<string, object> data, Dictionary<string, object> pair, Dictionary<string, object> worker,
            Dictionary<string, object> desired, Dictionary<string, object> installation, DateTimeOffset now)
        {
            string id = Text(pair, "TargetNodeID"), ip = Text(pair, "TargetIP");
            if (!RelaySettings.StrictPairRuntimeReady(data, pair, worker, desired, installation, now, false) || !ValidPeerId(id) || !ValidPeerIp(ip))
                return "当前生效设备：尚未确认。下拉框表示待保存或已保存的选择，不代表通道已经生效。";
            RoutePeer peer = Peers(data).FirstOrDefault(p => p.Id == id && p.Ip == ip);
            string name = peer == null ? ip : Safe(peer.Name, ip) + " · " + ip;
            return "当前生效设备：本机 → " + name +
                (desired != null && (Text(desired, "TargetPeerId") != id || Text(desired, "TargetPeerIp") != ip) ? "\n已保存的另一个目标仍待验证，尚未替换此通道。" : "");
        }
        internal static string MeasurementText(Dictionary<string, object> data, RoutePeer selected)
        {
            bool supported = Flag(Map(Get(data, "Capabilities")), "MeasurementTargetSupported") == true;
            if ((selected != null && selected.Ip != "@@TARGET_IP@@") || !supported)
                return "通过安装配置选择目标及其测速资源。订阅和流量预算可在此直接调整。";
            return "当前目标已绑定静态下载资源，后台按实际下载速度比较订阅节点。";
        }
        internal static bool TryGetAuxiliaryLoginUri(Dictionary<string, object> data, DateTimeOffset now, out Uri uri)
        {
            uri = null; string url = Text(data, "AuxiliaryAuthUrl"); object schema = Get(data, "SchemaVersion");
            if (!(schema is int) || (int)schema != 1 || !FreshManager(data, now) ||
                Flag(Map(Get(data, "Capabilities")), "StrictIsolation") != true || Flag(data, "AuxiliaryIdentityNeedsRepair") != false ||
                Flag(data, "AuxiliaryLoginRequired") != true || String.IsNullOrEmpty(url) || url.Length > 512 || url.Any(Char.IsControl)) return false;
            Uri candidate;
            if (!Uri.TryCreate(url, UriKind.Absolute, out candidate) || candidate.Scheme != "https" ||
                candidate.DnsSafeHost != "login.tailscale.com" || candidate.Port != 443 || !String.IsNullOrEmpty(candidate.UserInfo) ||
                !String.IsNullOrEmpty(candidate.Query) || !String.IsNullOrEmpty(candidate.Fragment) ||
                !System.Text.RegularExpressions.Regex.IsMatch(candidate.AbsolutePath, @"\A/a/[A-Za-z0-9]+\z")) return false;
            uri = candidate; return true;
        }
        internal static string AuxiliaryIdentityText(Dictionary<string, object> data, DateTimeOffset now)
        {
            if (Flag(Map(Get(data, "Capabilities")), "StrictIsolation") != true) return "";
            if (Flag(data, "AuxiliaryIdentityNeedsRepair") == true) return "辅助身份资料损坏，通道已暂停。请恢复已有身份备份；这里不会注册新设备。";
            if (Flag(data, "AuxiliaryLoginRequired") == true)
            {
                Uri uri;
                return TryGetAuxiliaryLoginUri(data, now, out uri) ? "既有辅助身份需要重新登录。仅点击按钮后打开 Tailscale 官方登录页；不会自动新建身份。" : "辅助身份需要重新登录，正在等待有效的官方登录入口，请稍后刷新。";
            }
            return "";
        }
        internal static Dictionary<string, object> ConfigurationRequest(RoutePeer peer, long daily, long monthly, string requestId)
        {
            Guid id;
            if (peer == null || !ValidPeerId(peer.Id) || !ValidPeerIp(peer.Ip) || !Guid.TryParseExact(requestId, "D", out id) ||
                daily < 0 || daily > 128 * MiB || monthly < 0 || monthly > 4096 * MiB || (daily > 0 && monthly > 0 && daily > monthly))
                throw new InvalidOperationException("请选择目标设备，并填写有效的日、月自动测速额度。");
            return new Dictionary<string, object> { { "SchemaVersion", 1 }, { "RequestId", requestId }, { "Operation", "Configure" },
                { "TargetPeerId", peer.Id }, { "TargetPeerIp", peer.Ip }, { "DailyBudgetBytes", daily }, { "MonthlyBudgetBytes", monthly },
                { "OptimizeOnEnable", true }, { "ScanIntervalSeconds", 7200 } };
        }
        private static void Release(object value) { if (value != null && Marshal.IsComObject(value)) Marshal.FinalReleaseComObject(value); }
        internal static void SubmitConfiguration(Dictionary<string, object> request)
        {
            string id = Text(request, "RequestId"); Guid parsed;
            if (!Guid.TryParseExact(id, "D", out parsed)) throw new InvalidOperationException("配置请求无效。");
            DirectoryInfo directory = new DirectoryInfo(Inbox);
            if (!directory.Exists || (directory.Attributes & FileAttributes.ReparsePoint) != 0 || (directory.Parent.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("连接设置后台尚未安装，当前连接保持不变。");
            string path = Path.Combine(Inbox, ConfigureFile), temporary = Path.Combine(Inbox, ".route-" + parsed.ToString("N") + ".tmp");
            object service = null, folder = null, task = null, running = null; bool submitted = false;
            try
            {
                service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true)); ((dynamic)service).Connect();
                folder = ((dynamic)service).GetFolder(@"\"); task = ((dynamic)folder).GetTask(ConfigureTask);
                // The preceding receipt can arrive a few milliseconds before
                // IgnoreNew releases its task instance. Wait off the UI thread
                // before replacing the fixed inbox, then submit exactly once.
                Stopwatch ready = Stopwatch.StartNew();
                while ((int)((dynamic)task).State == 4 && ready.ElapsedMilliseconds < 3000) System.Threading.Thread.Sleep(100);
                if ((int)((dynamic)task).State == 4) throw new InvalidOperationException("连接设置正在保存，请等待当前操作结束。");
                byte[] bytes = new UTF8Encoding(false).GetBytes(new JavaScriptSerializer().Serialize(request));
                if (bytes.Length > 16384) throw new InvalidOperationException("配置请求过长。");
                using (FileStream stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { stream.Write(bytes, 0, bytes.Length); stream.Flush(true); }
                if (File.Exists(path)) { if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new InvalidOperationException("连接设置入口不可用。"); File.Replace(temporary, path, null); }
                else File.Move(temporary, path);
                running = ((dynamic)task).Run(null); submitted = true;
            }
            catch (InvalidOperationException) { throw; }
            catch { throw new InvalidOperationException("无法提交连接设置。当前配置保持不变，请稍后重试。"); }
            finally
            {
                try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
                if (!submitted) try { if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0 && new FileInfo(path).Length <= 16384 && Text(Parse(File.ReadAllText(path)), "RequestId") == id) File.Delete(path); } catch { }
                Release(running); Release(task); Release(folder); Release(service);
            }
        }

        private static TextBlock Label(string text, double size, Brush color)
        { return new TextBlock { Text = text, FontSize = size, Foreground = color, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 3, 0, 5) }; }
        private static StackPanel Section(StackPanel parent, string title)
        {
            StackPanel body = new StackPanel { Margin = new Thickness(16, 12, 16, 13) };
            body.Children.Add(Label(title, 15, Brushes.White));
            parent.Children.Add(new Border { Background = new SolidColorBrush(Color.FromRgb(36, 43, 58)), CornerRadius = new CornerRadius(10), Margin = new Thickness(0, 0, 0, 12), Child = body });
            return body;
        }
        public static void Show(Window owner) { CreateDialog(owner).ShowDialog(); }
        internal static Window CreateDialog(Window owner)
        {
            Window dialog = new Window { Title = "连接与流量", Width = 650, Height = 790, MinWidth = 580, MinHeight = 540,
                WindowStartupLocation = WindowStartupLocation.CenterOwner, Owner = owner, Background = new SolidColorBrush(Color.FromRgb(24, 30, 42)),
                Foreground = Brushes.White, FontFamily = new FontFamily("Microsoft YaHei UI"), FontSize = 12, ShowInTaskbar = true };
            StackPanel page = new StackPanel { Margin = new Thickness(22, 18, 22, 18) };
            page.Children.Add(Label("连接与流量", 22, Brushes.White));
            page.Children.Add(Label("设备路线优化 · 独立订阅与自动测速", 12, Muted));
            page.Children.Add(Label("严格通道范围：本机主动发起的 TCP/UDP IPv4。远端使用本机原 IP 主动连接及 ICMP 不纳入。", 11, Muted));
            StackPanel connection = Section(page, "连接对象");
            TextBlock self = Label("本机：" + Environment.MachineName + "（正在读取 Tailscale 地址）", 12, Muted); connection.Children.Add(self);
            ComboBox peers = new ComboBox { MinHeight = 32, Margin = new Thickness(0, 4, 0, 6), Foreground = Brushes.Black };
            AutomationProperties.SetName(peers, "目标 Tailscale 设备"); connection.Children.Add(peers);
            connection.Children.Add(Label("当前目标由部署配置绑定。更换目标时，请修改 config.local.json 的目标和测速地址，再运行 Install.ps1 -Reconfigure。", 11, Muted));
            TextBlock isolation = Label("尚未启用严格设备隔离", 12, Warning); connection.Children.Add(isolation);
            AutomationProperties.SetName(isolation, "设备通道状态");
            TextBlock activeTarget = Label("当前生效设备：尚未确认。", 11, Muted); connection.Children.Add(activeTarget);
            AutomationProperties.SetName(activeTarget, "实际生效设备");
            TextBlock measurement = Label("目标与测速资源由部署配置绑定。", 11, Muted); connection.Children.Add(measurement);
            AutomationProperties.SetName(measurement, "下载测速支持范围");
            TextBlock identityStatus = Label("", 11, Warning); identityStatus.Visibility = Visibility.Collapsed; connection.Children.Add(identityStatus);
            AutomationProperties.SetName(identityStatus, "辅助身份状态");
            Button loginAuxiliary = new Button { Content = "重新登录既有辅助身份", Height = 29, Padding = new Thickness(10, 0, 10, 0),
                HorizontalAlignment = HorizontalAlignment.Left, Foreground = Brushes.Black, IsEnabled = false, Visibility = Visibility.Collapsed };
            connection.Children.Add(loginAuxiliary);
            TextBlock applied = Label("尚未读取连接设置；选择目标不等于已经生效。", 11, Muted); connection.Children.Add(applied);
            StackPanel budget = Section(page, "自动测速预算（手动开关另计）");
            StackPanel budgetRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 5, 0, 6) };
            TextBox daily = new TextBox { Text = "64", Width = 75, Height = 29, Padding = new Thickness(5), Foreground = Brushes.Black };
            TextBox monthly = new TextBox { Text = "1024", Width = 85, Height = 29, Padding = new Thickness(5), Foreground = Brushes.Black };
            AutomationProperties.SetName(daily, "每天自动测速额度 MiB"); AutomationProperties.SetName(monthly, "每月自动测速额度 MiB");
            budgetRow.Children.Add(Label("每日 ", 12, Muted)); budgetRow.Children.Add(daily); budgetRow.Children.Add(Label(" MiB    每月 ", 12, Muted)); budgetRow.Children.Add(monthly); budgetRow.Children.Add(Label(" MiB", 12, Muted)); budget.Children.Add(budgetRow);
            budget.Children.Add(Label("默认每日 64 MiB、每月 1024 MiB，均为上限，并非必耗流量；0 表示暂停下载测速。仅约束候选下载测速，不含健康探测、控制、保活和正常业务流量；普通业务不按此额度封顶。", 11, Muted));
            budget.Children.Add(Label("每轮先预留 12 MiB；非零日额度或月剩余额度低于 12 MiB 时，会等待额度恢复，不启动新一轮。", 11, Muted));
            budget.Children.Add(Label("每次关闭后重新开启都会请求优化，等待空闲后执行；完成分批扫描后每 2 小时再检查。这是检查计划，忙碌或额度不足时会延后，不保证每次完成全池测速。", 11, Muted));
            TextBlock configStatus = Label("默认值尚未应用，需后台确认保存。", 11, Warning); budget.Children.Add(configStatus);
            Button saveConfig = new Button { Content = "保存测速预算", Height = 31, Width = 125, HorizontalAlignment = HorizontalAlignment.Right, Foreground = Brushes.Black, IsEnabled = false }; budget.Children.Add(saveConfig);
            StackPanel subscription = Section(page, "独立订阅");
            subscription.Children.Add(Label("Clash / Mihomo 兼容 HTTP(S) 订阅；主梯子的订阅、节点和开关独立。", 11, Muted));
            PasswordBox urlInput = new PasswordBox { Height = 31, MaxLength = 8192, Padding = new Thickness(5), Foreground = Brushes.Black };
            AutomationProperties.SetName(urlInput, "独立加速订阅链接"); subscription.Children.Add(urlInput);
            TextBlock subscriptionStatus = Label("验证失败会保留原路线；链接不会显示在用量记录中。", 11, Muted); subscription.Children.Add(subscriptionStatus);
            Button saveSubscription = new Button { Content = "验证并保存订阅", Width = 135, Height = 31, HorizontalAlignment = HorizontalAlignment.Right, Foreground = Brushes.Black }; subscription.Children.Add(saveSubscription);
            StackPanel usage = Section(page, "流量记录");
            ComboBox usageSubscription = new ComboBox { MinHeight = 30, Margin = new Thickness(0, 3, 0, 6), Foreground = Brushes.Black };
            AutomationProperties.SetName(usageSubscription, "查看订阅流量记录"); usageSubscription.ToolTip = "选择要查看的当前或留存订阅记录。"; usage.Children.Add(usageSubscription);
            TextBlock providerUsage = Label("服务商全账户：尚未记录", 13, Brushes.White); usage.Children.Add(providerUsage);
            TextBlock toolUsage = Label("本工具本月：尚未记录", 13, Brushes.White); usage.Children.Add(toolUsage);
            usage.Children.Add(Label("服务商统计可能包含其他设备和软件；本工具记录单独计算，估算值不等同于服务商账单。", 11, Muted));
            TextBlock history = Label("历史月份：尚未记录", 11, Muted); usage.Children.Add(history);
            Button refresh = new Button { Content = "刷新状态", Width = 95, Height = 29, HorizontalAlignment = HorizontalAlignment.Right, Foreground = Brushes.Black }; usage.Children.Add(refresh);
            dialog.Content = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Content = page };
            bool closed = false, refreshing = false, configBusy = false, dirty = false, applying = false, configured = false;
            Dictionary<string, object> manager = null; Dictionary<string, object> peerSource = null;
            Action showUsage = delegate { RouteUsageChoice choice = usageSubscription.SelectedItem as RouteUsageChoice; Dictionary<string, object> data = choice == null ? null : choice.Data;
                providerUsage.Text = DescribeProvider(data); toolUsage.Text = DescribeTool(data); history.Text = DescribeHistory(data); };
            usageSubscription.SelectionChanged += delegate { showUsage(); };
            Action updateSave = delegate { saveConfig.IsEnabled = !configBusy && Flag(Map(Get(manager, "Capabilities")), "CanConfigure") == true && peers.SelectedItem is RoutePeer; };
            daily.TextChanged += delegate { if (!applying) dirty = true; }; monthly.TextChanged += delegate { if (!applying) dirty = true; };
            peers.SelectionChanged += delegate { if (!applying) dirty = true; measurement.Text = MeasurementText(manager, peers.SelectedItem as RoutePeer); updateSave(); };
            Func<bool, Task> refreshStatus = async loadPeers =>
            {
                if (closed || refreshing) return; refreshing = true;
                try
                {
                    Dictionary<string, object>[] values = await Task.Run(delegate { return new[] { Read("route-manager-status.json"), Read("usage-status.json"), Read("strict-pair-status.json"), Read("status.json"), Read("route-settings.json"), Read("install-state.json") }; });
                    if (closed) return; manager = values[0];
                    if (Get(manager, "Peers") is object[]) peerSource = manager;
                    else if (loadPeers) { Dictionary<string, object> fallback = await Task.Run(delegate { return ReadLocalPeers(); }); if (closed) return; if (fallback != null) peerSource = fallback; }
                    if (loadPeers || Get(manager, "Peers") is object[])
                    {
                        RoutePeer chosen = peers.SelectedItem as RoutePeer; string selectedId = chosen == null ? null : chosen.Id;
                        Dictionary<string, object> config = Map(Get(manager, "Configuration"));
                        if (!dirty) selectedId = Text(config, "TargetPeerId");
                        List<RoutePeer> choices = Peers(peerSource).Where(p => p.Ip == "@@TARGET_IP@@" && p.Id == "@@TARGET_ID@@").ToList(); applying = true; peers.ItemsSource = choices;
                        peers.SelectedItem = choices.FirstOrDefault(p => p.Id == selectedId) ?? (!dirty ? choices.FirstOrDefault(p => p.Ip == Text(config, "TargetPeerIp")) : null); applying = false;
                        Dictionary<string, object> local = Map(Get(peerSource, "Self")); self.Text = "本机：" + Safe(Text(local, "Name"), Environment.MachineName) + "  ·  " + Safe(Text(local, "TailscaleIp"), "地址尚未读取");
                    }
                    isolation.Text = IsolationText(manager, values[2], values[3], values[4], values[5], DateTimeOffset.UtcNow);
                    activeTarget.Text = DescribeActiveConfiguration(manager, values[2], values[3], values[4], values[5], DateTimeOffset.UtcNow);
                    measurement.Text = MeasurementText(manager, peers.SelectedItem as RoutePeer);
                    identityStatus.Text = AuxiliaryIdentityText(manager, DateTimeOffset.UtcNow);
                    identityStatus.Visibility = String.IsNullOrEmpty(identityStatus.Text) ? Visibility.Collapsed : Visibility.Visible;
                    Uri loginUri; bool canLogin = TryGetAuxiliaryLoginUri(manager, DateTimeOffset.UtcNow, out loginUri);
                    loginAuxiliary.IsEnabled = canLogin; loginAuxiliary.Visibility = canLogin ? Visibility.Visible : Visibility.Collapsed;
                    applied.Text = manager == null ? "后台尚未提供连接设置；当前连接方式保持不变。" : Safe(Text(manager, "Message"), "配置是否生效以后台确认状态为准。") + "\n" + Updated(Get(manager, "UpdatedUtc"));
                    if (!configured && !dirty)
                    {
                        Dictionary<string, object> config = Map(Get(manager, "Configuration")); long? day = Bytes(Get(config, "DailyBudgetBytes")), month = Bytes(Get(config, "MonthlyBudgetBytes"));
                        if (day.HasValue && day <= 128 * MiB && month.HasValue && month <= 4096 * MiB)
                        { applying = true; daily.Text = (day.Value / MiB).ToString(CultureInfo.InvariantCulture); monthly.Text = (month.Value / MiB).ToString(CultureInfo.InvariantCulture); applying = false; configured = true; configStatus.Text = Flag(manager, "Applied") == true ? "已读取后台确认的设置。" : "已读取保存值；尚未确认全部生效。"; }
                    }
                    RouteUsageChoice previousChoice = usageSubscription.SelectedItem as RouteUsageChoice;
                    List<RouteUsageChoice> records = UsageChoices(values[1]); usageSubscription.ItemsSource = records;
                    usageSubscription.SelectedItem = records.FirstOrDefault(r => previousChoice != null && r.Id == previousChoice.Id) ?? records.FirstOrDefault();
                    usageSubscription.IsEnabled = records.Count > 1; showUsage(); updateSave();
                }
                catch { if (!closed) { isolation.Text = "尚未确认严格设备隔离"; applied.Text = "读取状态暂时失败，请稍后刷新。已保存配置保持不变。"; loginAuxiliary.IsEnabled = false; loginAuxiliary.Visibility = Visibility.Collapsed; } }
                finally { refreshing = false; }
            };
            DispatcherTimer timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
            timer.Tick += async delegate { await refreshStatus(false); };
            dialog.Loaded += async delegate { await refreshStatus(true); if (!closed) timer.Start(); };
            refresh.Click += async delegate { await refreshStatus(true); };
            dialog.Closed += delegate { closed = true; timer.Stop(); urlInput.Clear(); };
            loginAuxiliary.Click += async delegate
            {
                loginAuxiliary.IsEnabled = false;
                try
                {
                    // Re-read on this explicit click: never retain/open an old login link
                    // from the timer, and never expose URLs or exception details in UI/logs.
                    Dictionary<string, object> latest = await Task.Run(delegate { return Read("route-manager-status.json"); });
                    if (closed) return; Uri uri;
                    if (!TryGetAuxiliaryLoginUri(latest, DateTimeOffset.UtcNow, out uri)) { identityStatus.Text = "登录入口已变化或暂不可用，请刷新后重试。"; return; }
                    Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
                    identityStatus.Text = "已打开官方登录页，请完成既有辅助身份的登录；此窗口会自动刷新状态。";
                }
                catch { if (!closed) identityStatus.Text = "暂时无法打开官方登录页，请刷新后重试。"; }
                finally { if (!closed) identityStatus.Visibility = Visibility.Visible; }
            };
            saveConfig.Click += async delegate
            {
                long day, month; RoutePeer peer = peers.SelectedItem as RoutePeer;
                if (!TryBudget(daily.Text, 128, out day) || !TryBudget(monthly.Text, 4096, out month) || (day > 0 && month > 0 && day > month)) { configStatus.Text = "每日填写 0–128、每月填写 0–4096 的整数 MiB；日额度不能超过非零月额度。"; return; }
                string id = Guid.NewGuid().ToString("D"); configBusy = true; updateSave(); configStatus.Text = "正在提交，等待后台确认…";
                try
                {
                    Dictionary<string, object> request = ConfigurationRequest(peer, day, month, id);
                    await Task.Run(delegate { SubmitConfiguration(request); });
                    Stopwatch wait = Stopwatch.StartNew();
                    while (!closed && wait.Elapsed.TotalSeconds < 120)
                    {
                        await Task.Delay(1000); Dictionary<string, object> result = await Task.Run(delegate { return ReadConfigurationResult(id); });
                        if (closed) return; if (Text(result, "RequestId") != id) continue;
                        string state = Text(result, "State"); configStatus.Text = Safe(Text(result, "Message"), "后台正在处理…");
                        if (state == "Error") return;
                        if (state == "Success" || state == "Applied" || state == "PendingIsolation")
                        { configStatus.Text = Flag(result, "Applied") == true ? "设置已由后台确认生效。" : "设置已保存；严格设备隔离尚未生效。"; dirty = false; configured = false; await refreshStatus(false); return; }
                    }
                    if (!closed) configStatus.Text = "尚未收到完成确认，不能视为已经生效。请稍后刷新。";
                }
                catch (Exception error) { if (!closed) configStatus.Text = Safe(error.Message, "保存失败，当前连接保持不变。"); }
                finally { configBusy = false; if (!closed) updateSave(); }
            };
            saveSubscription.Click += async delegate
            {
                string url = urlInput.Password.Trim(); if (!SubscriptionSettings.IsValidUrl(url)) { subscriptionStatus.Text = "请填写有效的 HTTP 或 HTTPS 订阅链接。"; return; }
                string id = Guid.NewGuid().ToString("D"); saveSubscription.IsEnabled = urlInput.IsEnabled = false; urlInput.Clear(); subscriptionStatus.Text = "正在验证，原路线继续工作…";
                try
                {
                    await Task.Run(delegate { SubscriptionSettings.Submit(url, id); }); url = null; Stopwatch wait = Stopwatch.StartNew();
                    while (!closed && wait.Elapsed.TotalSeconds < 240)
                    {
                        await Task.Delay(1200); Dictionary<string, object> result = await Task.Run(delegate { return SubscriptionSettings.ReadStatus(id); });
                        if (closed) return; if (result == null) continue;
                        subscriptionStatus.Text = Safe(Text(result, "Message"), "正在验证订阅…");
                        if (Text(result, "State") == "Success" || Text(result, "State") == "Error") { await refreshStatus(false); return; }
                    }
                    if (!closed) subscriptionStatus.Text = "后台尚未确认完成，可稍后刷新查看。";
                }
                catch (Exception error) { if (!closed) subscriptionStatus.Text = Safe(error.Message, "订阅保存失败，原路线保持。"); }
                finally { url = null; if (!closed) saveSubscription.IsEnabled = urlInput.IsEnabled = true; }
            };
            return dialog;
        }

        internal static string DescribeProvider(Dictionary<string, object> usage)
        {
            Dictionary<string, object> account = Map(Get(usage, "ProviderAccount"));
            if (account == null) return "服务商全账户：尚未记录\n服务商未返回计量数据时显示未知。";
            long? upload = Bytes(Get(account, "UploadBytes")), download = Bytes(Get(account, "DownloadBytes"));
            object used = Get(account, "UsedBytes");
            if (!Bytes(used).HasValue) used = upload.HasValue && download.HasValue && upload <= Int64.MaxValue - download ? (object)(upload.Value + download.Value) : null;
            string warning = Flag(account, "IsExpired") == true ? "\n服务商报告订阅已过期。" : Flag(account, "QuotaExhausted") == true ? "\n服务商报告账户额度已用尽。" : "";
            if (Flag(account, "CounterDecreaseDetected") == true) warning += "\n服务商计数发生回退，按最新快照显示。";
            string total = Bytes(Get(account, "TotalBytes")) == 0 ? "未知" : Quantity(Get(account, "TotalBytes"));
            return "服务商全账户：已用 " + Quantity(used) + " / 总额 " + total +
                "\n剩余：" + Quantity(Get(account, "RemainingBytes")) + "  ·  到期：" + (Get(account, "ExpireUtc") == null ? "未知" : Updated(Get(account, "ExpireUtc"))) +
                "\n缓存读取时间：" + Updated(Get(account, "CapturedUtc")) +
                "\n额度随订阅刷新；不是实时服务商查询。未提供计量信息时显示未知。" + warning;
        }
        internal static string DescribeTool(Dictionary<string, object> usage)
        {
            Dictionary<string, object> month = Map(Get(usage, "ToolMonth"));
            if (month == null) return "本工具本月：尚未记录\n尚未开始计量，不代表用量为 0。";
            Dictionary<string, object> probe = Map(Get(month, "AutomaticProbe"));
            Dictionary<string, object> manual = Map(Get(month, "ManualEnableProbe"));
            string paused = Flag(usage, "IsHistorical") == true ? "留存订阅记录（非当前线路）。\n" : Text(usage, "AccountingState") == "Unavailable" ? "计量暂不可用，以下为最近记录。\n" : "";
            return paused + "本工具 " + Safe(Text(month, "Month"), "本月") + " · 所选订阅：已跟踪 " + Quantity(Get(month, "TrackedBytes")) +
                "\n健康探测估算：" + Quantity(Get(month, "HealthEstimatedBytes")) + "  ·  其他估算：" + Quantity(Get(month, "OtherEstimatedBytes")) +
                "\n健康探测按约 8 KiB/次估算，未计入核心跟踪；不是服务商扣费。" +
                "\n全部订阅已跟踪：" + Quantity(Get(month, "AllSubscriptionsTrackedBytes")) + "（含尚未归属 " + Quantity(Get(month, "UnknownAttributionTrackedBytes")) + "）" +
                "\n自动测速合计本月计入：" + Quantity(Get(probe, "MonthCountedBytes")) + " / " + Quantity(Get(probe, "MonthlyBudgetBytes")) +
                "；今日：" + Quantity(Get(probe, "DayCountedBytes")) + " / " + Quantity(Get(probe, "DailyBudgetBytes")) +
                "\n手动开关测速（独立计量，不受自动额度限制）：本月 " + Quantity(Get(manual, "MonthCountedBytes")) + "；今日 " + Quantity(Get(manual, "DayCountedBytes")) +
                "\n测速计量与已跟踪流量可能重叠，不相加；账单以服务商为准。\n" + Updated(Get(usage, "UpdatedUtc"));
        }
        internal static string DescribeHistory(Dictionary<string, object> usage)
        {
            object[] history = Get(usage, "History") as object[]; if (history == null || history.Length == 0) return "历史月份：尚未记录";
            List<string> rows = new List<string> { "历史月份 · 已跟踪 / 补充估算" };
            foreach (Dictionary<string, object> row in history.Select(Map).OrderByDescending(r => Text(r, "Month"), StringComparer.Ordinal).Take(12))
            { string month = Text(row, "Month"); DateTime parsed; if (!DateTime.TryParseExact(month, "yyyy-MM", CultureInfo.InvariantCulture, DateTimeStyles.None, out parsed)) continue; rows.Add(month + "    " + Quantity(Get(row, "TrackedBytes")) + " / " + Quantity(Get(row, "EstimatedBytes")) + "\n测速结算（含手动）：" + Quantity(Get(row, "ProbeSettledBytes")) + "（与跟踪重叠）"); }
            return rows.Count == 1 ? "历史月份：尚未记录" : String.Join("\n", rows);
        }
        internal static List<RouteUsageChoice> UsageChoices(Dictionary<string, object> usage)
        {
            List<RouteUsageChoice> choices = new List<RouteUsageChoice>();
            if (usage == null) return choices;
            string currentId = Text(usage, "SubscriptionId") ?? "current";
            Func<string, string, bool, string> label = (name, host, current) => Safe(name, current ? "当前订阅" : "留存订阅") +
                (String.IsNullOrEmpty(host) || Uri.CheckHostName(host) == UriHostNameType.Unknown ? "" : " · " + host) + (current ? "（当前）" : "（历史）");
            Dictionary<string, object> metadata = new Dictionary<string, object>();
            foreach (Dictionary<string, object> row in (Get(usage, "Subscriptions") as object[] ?? new object[0]).Take(64).Select(Map))
            { string id = Text(row, "SubscriptionId"); if (!String.IsNullOrEmpty(id) && !metadata.ContainsKey(id)) metadata[id] = row; }
            Dictionary<string, object> currentMetadata = Map(Get(metadata, currentId));
            choices.Add(new RouteUsageChoice { Id = currentId, Data = usage, Label = label(Text(usage, "SubscriptionName") ?? Text(currentMetadata, "Name"), Text(usage, "SourceHost") ?? Text(currentMetadata, "SourceHost"), true) });
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal) { currentId };
            foreach (Dictionary<string, object> row in (Get(usage, "SubscriptionHistory") as object[] ?? new object[0]).Take(64).Select(Map))
            {
                string id = Text(row, "SubscriptionId"); if (String.IsNullOrEmpty(id) || !seen.Add(id)) continue;
                Dictionary<string, object> copy = new Dictionary<string, object>(row); copy["IsHistorical"] = true;
                Dictionary<string, object> info = Map(Get(metadata, id));
                choices.Add(new RouteUsageChoice { Id = id, Data = copy, Label = label(Text(row, "Name") ?? Text(info, "Name"), Text(row, "SourceHost") ?? Text(info, "SourceHost"), false) });
            }
            return choices;
        }
    }
}
