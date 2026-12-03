using System;
using System.Collections.Generic;
using System.Web.Script.Serialization;
namespace TailRouteWidget
{
    public static class EnableOptimizationTests
    {
        static int checks;
        static void Check(bool value) { if (!value) throw new Exception("Optimization status contract failed."); checks++; }
        public static void Main()
        {
            string id = Guid.NewGuid().ToString("D");
            var request = new Dictionary<string, object> { { "Reason", "UserEnabled" }, { "RequestId", id } };
            var worker = new Dictionary<string, object> { { "DownloadRouteEnableOptimizationState", "Pending" }, { "DownloadRouteProbeState", "WaitingForIdle" } };
            var serializer = new JavaScriptSerializer();
            var connected = new RelaySnapshot(RelayState.Enabled, true, "Connected");
            Func<RelaySnapshot> assess = () => RelaySettings.AssessEnableOptimization(connected, serializer.Serialize(worker), serializer.Serialize(request));
            Check(assess().State == RelayState.Selecting);
            Check(assess().CanToggle);
            Check(LegacyWidgetOptimization.Evaluate(worker, request)[0] == "Selecting");
            var manual = new Dictionary<string, object> { { "DayCountedBytes", 5242880L }, { "MonthCountedBytes", 12582912L } };
            var usage = new Dictionary<string, object> { { "ToolMonth", new Dictionary<string, object> { { "ManualEnableProbe", manual } } } };
            Check(LegacyWidgetOptimization.AppendManualUsage("Existing", usage).Contains("5.00 MiB"));
            worker["DownloadRouteEnableOptimizationState"] = "Completed";
            worker["DownloadRouteCompletedOptimizeRequestId"] = Guid.NewGuid().ToString("D");
            Check(assess().State == RelayState.Selecting);
            Check(LegacyWidgetOptimization.Evaluate(worker, request)[0] == "Selecting");
            worker["DownloadRouteCompletedOptimizeRequestId"] = id;
            worker["DownloadRouteEnableOptimizationChanged"] = false;
            Check(assess().State == RelayState.Enabled && assess().Message.Contains("保留当前路线"));
            Check(LegacyWidgetOptimization.Evaluate(worker, request)[1].Contains("保留当前路线"));
            worker["DownloadRouteEnableOptimizationChanged"] = true;
            Check(assess().Message.Contains("已切换"));
            worker["DownloadRouteSpeedSearchState"] = "Searching";
            worker["DownloadRouteSpeedSearchAttemptedCount"] = 6;
            worker["DownloadRoutePoolCount"] = 46;
            worker["DownloadRouteSpeedSearchQualifiedCount"] = 2;
            worker["DownloadRouteSpeedSearchFailedCount"] = 3;
            Check(assess().Message.Contains("6/46") && assess().Message.Contains("完整复测 2"));
            Check(LegacyWidgetOptimization.Evaluate(worker, request)[1].Contains("失败 3"));
            worker["DownloadRouteSpeedSearchState"] = "Exhausted";
            Check(assess().Message.Contains("仍未找到稳定达标"));
            Check(LegacyWidgetOptimization.Evaluate(worker, request)[1].Contains("仍未找到稳定达标"));
            worker["DownloadRouteSpeedSearchState"] = "TargetMet";
            Check(assess().Message.Contains("达标路线"));
            worker.Remove("DownloadRouteSpeedSearchState");
            var degraded = new RelaySnapshot(RelayState.Degraded, true, "Disconnected");
            Check(Object.ReferenceEquals(degraded, RelaySettings.AssessEnableOptimization(degraded, serializer.Serialize(worker), serializer.Serialize(request))));
            request["RequestId"] = "invalid";
            Check(assess().State == RelayState.Selecting);
            Check(LegacyWidgetOptimization.Evaluate(worker, request)[0] == "Selecting");
            Console.WriteLine("{\"Suite\":\"OptimizationWidget\",\"State\":\"Passed\",\"Assertions\":" + checks + ",\"UiActions\":0}");
        }
    }
}
