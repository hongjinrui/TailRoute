using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Web.Script.Serialization;

namespace TailRouteWidget
{
    // Adapter for an existing combined desktop widget. The original reader
    // remains responsible for channel, identity and route lease verification.
    public static class LegacyWidgetOptimization
    {
        private const string Root = @"C:\ProgramData\TailRoute";
        private static object Get(Dictionary<string, object> data, string name)
        { object value; return data != null && data.TryGetValue(name, out value) ? value : null; }
        private static Dictionary<string, object> Read(string name)
        {
            string path = Path.Combine(Root, name);
            if (new FileInfo(path).Length > 65536) throw new IOException("Status is too large.");
            return new JavaScriptSerializer { MaxJsonLength = 65536, RecursionLimit = 32 }
                .Deserialize<Dictionary<string, object>>(File.ReadAllText(path));
        }
        public static object Assess(object snapshot)
        {
            if (snapshot == null) return snapshot;
            Type type = snapshot.GetType();
            object state = type.GetProperty("State").GetValue(snapshot, null);
            object enabled = type.GetProperty("Enabled").GetValue(snapshot, null);
            if (Convert.ToString(state, CultureInfo.InvariantCulture) != "Enabled" || !Equals(enabled, true)) return snapshot;
            string next = "Selecting", message;
            try
            {
                string[] result = Evaluate(Read("status.json"), Read("optimize.request.json"));
                next = result[0]; message = result[1];
            }
            catch { message = "通道已连通；暂时无法确认本次线路优化结果，尚未显示完成。可点击关闭。"; }
            ConstructorInfo ctor = type.GetConstructor(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic,
                null, new Type[] { state.GetType(), typeof(bool?), typeof(string) }, null);
            if (ctor == null) throw new InvalidOperationException("Widget snapshot format changed.");
            return ctor.Invoke(new object[] { Enum.Parse(state.GetType(), next), (bool?)true, message });
        }
        public static string[] Evaluate(Dictionary<string, object> worker, Dictionary<string, object> request)
        {
            Guid requested, completed;
            bool done = Equals(Get(request, "Reason"), "UserEnabled") &&
                Guid.TryParse(Get(request, "RequestId") as string, out requested) && requested != Guid.Empty &&
                Guid.TryParse(Get(worker, "DownloadRouteCompletedOptimizeRequestId") as string, out completed) && requested == completed &&
                Equals(Get(worker, "DownloadRouteEnableOptimizationState"), "Completed");
            if (done) return new string[] { "Enabled", CompletionMessage(worker) };
            string phase = Get(worker, "DownloadRouteProbeState") as string;
            string progress = phase == "WaitingForIdle" ? "等待连续 60 秒业务空闲后测速" :
                phase == "Measuring" ? "正在进行实际下载比较" :
                Equals(Get(worker, "DownloadRouteEnableOptimizationState"), "Applying") ? "正在应用并确认测速结果" :
                Equals(Get(worker, "DownloadRouteEnableOptimizationState"), "Retrying") ? "上次比较未完成，等待重试" : "等待本次测速比较";
            return new string[] { "Selecting", "通道已连通；本次线路优化尚未完成：" + SearchProgress(worker) + progress + "。可点击关闭。" };
        }
        public static string SearchProgress(Dictionary<string, object> worker)
        {
            if (Equals(Get(worker, "DownloadRouteSpeedSearchState"), "Exhausted"))
                return "可测候选已检查，仍未找到稳定达标路线；未确认的比较继续保留，等待后续检查；";
            if (!Equals(Get(worker, "DownloadRouteSpeedSearchState"), "Searching")) return "";
            return "低速扩大搜索，已检查 " + Convert.ToString(Get(worker, "DownloadRouteSpeedSearchAttemptedCount"), CultureInfo.InvariantCulture) +
                "/" + Convert.ToString(Get(worker, "DownloadRoutePoolCount"), CultureInfo.InvariantCulture) +
                " 节点（完整复测 " + Convert.ToString(Get(worker, "DownloadRouteSpeedSearchQualifiedCount"), CultureInfo.InvariantCulture) +
                "，失败 " + Convert.ToString(Get(worker, "DownloadRouteSpeedSearchFailedCount"), CultureInfo.InvariantCulture) + "）；";
        }
        public static string CompletionMessage(Dictionary<string, object> worker)
        {
            string search = Get(worker, "DownloadRouteSpeedSearchState") as string;
            if (search == "Searching") return "通道已启用；" + SearchProgress(worker) + "找到稳定达标路线即停止。";
            if (search == "Exhausted") return "本轮比较已完成；可测候选已检查，仍未找到稳定达标路线，保留已确认路线。";
            if (search == "TargetMet") return "本轮比较已找到经两次完整测速确认的达标路线。";
            return Equals(Get(worker, "DownloadRouteEnableOptimizationChanged"), true) ?
                "本轮测速比较已完成，已切换并确认更快路线。" : "本轮测速比较已完成，保留当前路线。";
        }
        private static string MiB(object value)
        {
            if (value == null) return "未知";
            try { return (Convert.ToDecimal(value, CultureInfo.InvariantCulture) / 1048576M).ToString("0.00", CultureInfo.InvariantCulture) + " MiB"; }
            catch { return "未知"; }
        }
        public static string AppendManualUsage(string original, object usage)
        {
            var data = usage as Dictionary<string, object>;
            var month = Get(data, "ToolMonth") as Dictionary<string, object>;
            var manual = Get(month, "ManualEnableProbe") as Dictionary<string, object>;
            if (manual == null) return original + "\n手动开关测速：尚未单独记录。";
            return original + "\n手动开关测速（独立计量，不受自动额度限制）：今日 " + MiB(Get(manual, "DayCountedBytes")) +
                "；本月 " + MiB(Get(manual, "MonthCountedBytes")) + "。";
        }
    }
}
