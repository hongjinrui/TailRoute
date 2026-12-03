using System;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace TailRouteWidget {
 internal static class App {
  [STAThread] public static void Main() {
   bool first; using(var mutex=new Mutex(true,"Local\\TailRoute.Widget",out first)) {
    if(!first)return;
    var app=new Application();app.Run(new RouteWidget());
   }
  }
 }
 internal sealed class RouteWidget:Window {
  readonly Button toggle=new Button();readonly TextBlock status=new TextBlock();readonly DispatcherTimer timer=new DispatcherTimer();
  RelaySnapshot current;bool changing;
  public RouteWidget(){
   Title="TailRoute";Width=330;Height=160;WindowStyle=WindowStyle.None;ResizeMode=ResizeMode.NoResize;Topmost=true;ShowInTaskbar=false;AllowsTransparency=true;Background=Brushes.Transparent;
   Left=Math.Max(0,SystemParameters.WorkArea.Right-Width-20);Top=SystemParameters.WorkArea.Top+60;
   var body=new StackPanel{Margin=new Thickness(15)};var frame=new Border{CornerRadius=new CornerRadius(14),Background=new SolidColorBrush(Color.FromRgb(24,29,40)),Child=body};Content=frame;
   frame.MouseLeftButtonDown+=(s,e)=>{if(e.OriginalSource is Border||e.OriginalSource is TextBlock){try{DragMove();}catch{}}};
   var row=new DockPanel();var settings=new Button{Content="连接与流量…",Padding=new Thickness(6,2,6,2),FontSize=11};settings.Click+=(s,e)=>RouteSettings.Show(this);DockPanel.SetDock(settings,Dock.Right);row.Children.Add(settings);row.Children.Add(new TextBlock{Text="TailRoute",Foreground=Brushes.White,FontWeight=FontWeights.SemiBold,FontSize=16});body.Children.Add(row);
   toggle.Margin=new Thickness(0,10,0,5);toggle.Height=30;toggle.Click+=(s,e)=>{if(changing||current==null||!current.Enabled.HasValue)return;try{changing=true;RelaySettings.RequestToggle(!current.Enabled.Value);status.Text="正在提交…";}catch(Exception x){status.Text=x.Message;}finally{changing=false;}};body.Children.Add(toggle);
   status.Foreground=new SolidColorBrush(Color.FromRgb(179,192,211));status.FontSize=11;status.TextWrapping=TextWrapping.Wrap;body.Children.Add(status);
   var menu=new ContextMenu();var exit=new MenuItem{Header="退出浮标（保持连接状态）"};exit.Click+=(s,e)=>Close();menu.Items.Add(exit);ContextMenu=menu;
   timer.Interval=TimeSpan.FromSeconds(2);timer.Tick+=(s,e)=>Refresh();Loaded+=(s,e)=>{Refresh();timer.Start();};Closed+=(s,e)=>timer.Stop();
  }
  void Refresh(){
   current=RelaySettings.Read();string caption=current.State==RelayState.Disabled?"已关闭":current.State==RelayState.Disabling?"关闭中":
    current.State==RelayState.Enabled?"本轮已完成":current.State==RelayState.Selecting?"优化中":
    current.State==RelayState.Enabling||current.State==RelayState.WaitingChannel?"连接中":"状态待确认";
   toggle.Content="设备路线优化 · "+caption;toggle.IsEnabled=current.Enabled.HasValue&&current.State!=RelayState.Unknown&&current.State!=RelayState.Disabling;
   status.Text=current.Message??current.State.ToString();
  }
 }
}
