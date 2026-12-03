using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;

namespace TailRouteWidget
{
    // This dialog submits data to one installed task. It never changes the main proxy.
    internal static class SubscriptionSettings
    {
        private const string Inbox = @"C:\ProgramData\TailRouteInbox";
        private const string StatusPath = @"C:\ProgramData\TailRoute\subscription-status.json";
        private const string TaskName = "TailRoute-Relay-Subscription";

        internal static bool IsValidUrl(string value)
        {
            Uri uri;
            return value != null && value.Length > 0 && value.Length <= 8192 &&
                Uri.TryCreate(value, UriKind.Absolute, out uri) &&
                (uri.Scheme == "https" || uri.Scheme == "http") &&
                String.IsNullOrEmpty(uri.UserInfo) && String.IsNullOrEmpty(uri.Fragment) &&
                !String.IsNullOrEmpty(uri.Host) && value.IndexOfAny(new[] { '\r', '\n', '\0' }) < 0;
        }

        private static void CheckInbox()
        {
            DirectoryInfo directory = new DirectoryInfo(Inbox);
            if (!directory.Exists || (directory.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("独立订阅组件暂不可用，请稍后重试。");
            string parent = directory.Parent.FullName;
            if ((File.GetAttributes(parent) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("独立订阅目录暂不可用。");
        }

        internal static Dictionary<string, object> ReadStatus(string requestId)
        {
            try
            {
                using (FileStream stream = new FileStream(StatusPath, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete))
                {
                    if (stream.Length > 16384) return null;
                    using (StreamReader reader = new StreamReader(stream, Encoding.UTF8, true))
                    {
                        char[] buffer = new char[16385];
                        int count = reader.ReadBlock(buffer, 0, buffer.Length);
                        if (count > 16384) return null;
                        Dictionary<string, object> state = new JavaScriptSerializer { MaxJsonLength = 16384 }
                            .DeserializeObject(new string(buffer, 0, count)) as Dictionary<string, object>;
                        object id;
                        return state != null && state.TryGetValue("RequestId", out id) &&
                            (requestId == null || Equals(id, requestId)) ? state : null;
                    }
                }
            }
            catch { return null; }
        }

        internal static void Submit(string url, string requestId)
        {
            if (!IsValidUrl(url)) throw new InvalidOperationException("请粘贴有效的 HTTP 或 HTTPS 订阅链接。");
            Guid id;
            if (!Guid.TryParseExact(requestId, "D", out id)) throw new InvalidOperationException("请求标识无效。");
            CheckInbox();
            object service = null, folder = null, task = null, running = null;
            string temporary = Path.Combine(Inbox, ".request-" + id.ToString("N") + ".tmp");
            string path = Path.Combine(Inbox, "subscription.request.json");
            bool submitted = false;
            try
            {
                service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true));
                ((dynamic)service).Connect();
                folder = ((dynamic)service).GetFolder(@"\");
                task = ((dynamic)folder).GetTask(TaskName);
                if ((int)((dynamic)task).State == 4)
                    throw new InvalidOperationException("订阅更新仍在进行，请等待它结束。");
                string json = new JavaScriptSerializer().Serialize(new Dictionary<string, object> {
                    { "SchemaVersion", 1 }, { "RequestId", requestId }, { "Url", url }
                });
                byte[] bytes = new UTF8Encoding(false).GetBytes(json);
                // Backend limits bytes, not characters (URLs can contain Unicode).
                if (bytes.Length > 16384) throw new InvalidOperationException("订阅链接过长。");
                using (FileStream stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                { stream.Write(bytes, 0, bytes.Length); stream.Flush(true); }
                if (File.Exists(path))
                {
                    if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                        throw new InvalidOperationException("订阅入口暂不可用。");
                    File.Replace(temporary, path, null);
                }
                else File.Move(temporary, path);
                running = ((dynamic)task).Run(null);
                submitted = true;
            }
            catch (InvalidOperationException) { throw; }
            catch { throw new InvalidOperationException("无法提交独立订阅，请确认后台组件已安装。原有订阅保持可用。"); }
            finally
            {
                if (File.Exists(temporary)) File.Delete(temporary);
                if (!submitted) RemoveRequest(requestId);
                Release(running); Release(task); Release(folder); Release(service);
            }
        }

        private static void RemoveRequest(string requestId)
        {
            try
            {
                string path = Path.Combine(Inbox, "subscription.request.json");
                if (!File.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return;
                FileInfo file = new FileInfo(path);
                if (file.Length > 16384) return;
                Dictionary<string, object> data = new JavaScriptSerializer { MaxJsonLength = 16384 }
                    .DeserializeObject(File.ReadAllText(path)) as Dictionary<string, object>;
                object id;
                if (data != null && data.TryGetValue("RequestId", out id) && Equals(id, requestId)) File.Delete(path);
            }
            catch { }
        }

        private static void Release(object value)
        { if (value != null && Marshal.IsComObject(value)) Marshal.FinalReleaseComObject(value); }

        public static void Show(Window owner)
        {
            CreateDialog(owner).ShowDialog();
        }

        internal static Window CreateDialog(Window owner)
        {
            Window dialog = new Window {
                Title = "独立加速订阅", Width = 510, Height = 345, ResizeMode = ResizeMode.NoResize,
                WindowStartupLocation = WindowStartupLocation.CenterOwner, Owner = owner,
                ShowInTaskbar = true, Background = new SolidColorBrush(Color.FromRgb(30, 36, 49)),
                Foreground = Brushes.White, FontFamily = new FontFamily("Microsoft YaHei UI"), FontSize = 13
            };
            StackPanel content = new StackPanel { Margin = new Thickness(24) };
            content.Children.Add(new TextBlock { Text = "独立加速订阅", FontSize = 19, FontWeight = FontWeights.SemiBold });
            content.Children.Add(new TextBlock {
                Text = "粘贴 Clash / Mihomo 兼容订阅链接。程序会验证并自动发现节点，再按实际下载速度分批选路。",
                TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 13, 0, 14)
            });
            PasswordBox input = new PasswordBox { Height = 32, MaxLength = 8192, Padding = new Thickness(6),
                Background = Brushes.White, Foreground = Brushes.Black };
            AutomationProperties.SetName(input, "独立加速订阅链接");
            content.Children.Add(input);
            content.Children.Add(new TextBlock {
                Text = "独立保存；主梯子的订阅、节点与开关不变。链接包含密钥，请勿发送到聊天中。",
                TextWrapping = TextWrapping.Wrap, FontSize = 11, Foreground = Brushes.LightGray,
                Margin = new Thickness(0, 8, 0, 10)
            });
            TextBlock status = new TextBlock { Text = "验证失败会保留原路线。", TextWrapping = TextWrapping.Wrap, MinHeight = 34 };
            Dictionary<string, object> previous = ReadStatus(null);
            object previousState, previousCount, previousMessage;
            if (previous != null && previous.TryGetValue("State", out previousState))
            {
                if (Equals(previousState, "Success") && previous.TryGetValue("NodeCount", out previousCount))
                    status.Text = "当前独立订阅已验证，发现 " + Convert.ToString(previousCount) + " 个节点。";
                else if (previous.TryGetValue("Message", out previousMessage) && previousMessage is string)
                    status.Text = RelaySettings.CleanMessage((string)previousMessage);
            }
            content.Children.Add(status);
            Button save = new Button { Content = "验证并保存", Width = 120, Height = 32, HorizontalAlignment = HorizontalAlignment.Right,
                Foreground = Brushes.Black };
            content.Children.Add(save);
            bool closed = false;
            dialog.Closed += delegate { closed = true; input.Clear(); };
            save.Click += async delegate
            {
                string url = input.Password.Trim();
                if (!IsValidUrl(url)) { status.Text = "请粘贴有效的 HTTP 或 HTTPS 订阅链接。"; return; }
                save.IsEnabled = input.IsEnabled = false;
                input.Clear();
                string requestId = Guid.NewGuid().ToString("D");
                status.Text = "正在验证订阅，原路线继续工作…";
                try
                {
                    await Task.Run(delegate { Submit(url, requestId); });
                    url = null;
                    Stopwatch wait = Stopwatch.StartNew();
                    while (!closed && wait.Elapsed.TotalSeconds < 240)
                    {
                        await Task.Delay(1200);
                        Dictionary<string, object> state = await Task.Run(delegate { return ReadStatus(requestId); });
                        if (closed) return;
                        if (state == null) continue;
                        object rawState, message, count;
                        string result = state.TryGetValue("State", out rawState) ? rawState as string : "";
                        status.Text = state.TryGetValue("Message", out message) && message is string
                            ? RelaySettings.CleanMessage((string)message) : "正在验证订阅…";
                        if (result == "Success")
                        {
                            status.Text = "已保存，自动发现 " + (state.TryGetValue("NodeCount", out count) ? Convert.ToString(count) : "若干") +
                                " 个节点。加速开启时会在后台分批优化。";
                            return;
                        }
                        if (result == "Error") return;
                    }
                    if (!closed) status.Text = "后台尚未确认完成，可稍后重新打开检查。原路线不会因等待超时而被删除。";
                }
                catch (Exception error) { if (!closed) status.Text = RelaySettings.CleanMessage(error.Message); }
                finally { url = null; if (!closed) save.IsEnabled = input.IsEnabled = true; }
            };
            dialog.Content = content;
            return dialog;
        }
    }
}
