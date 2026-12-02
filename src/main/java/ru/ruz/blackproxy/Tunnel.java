package ru.ruz.blackproxy;
import android.app.*;
import android.content.*;
import android.net.VpnService;
import android.os.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import hev.htproxy.TProxyService;
import org.json.JSONObject;
import ru.ruz.blackproxy.plus.R;
public final class Tunnel extends VpnService {
 static final String END="blackproxy.STOP";
 static volatile int state;static volatile String detail="";
 static final ExecutorService queue=Executors.newSingleThreadExecutor();
 final Handler main=new Handler(Looper.getMainLooper());volatile int generation;int lastId;
 Engine engine;ParcelFileDescriptor fd;boolean nativeStarted;
 public void onCreate(){super.onCreate();getSystemService(NotificationManager.class).createNotificationChannel(new NotificationChannel("tunnel","Прокси",NotificationManager.IMPORTANCE_LOW));}
 Notification note(String text){
  int f=PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT;
  return new Notification.Builder(this,"tunnel").setContentTitle("Black Proxy Plus").setContentText(text).setOnlyAlertOnce(true).setOngoing(true).setSmallIcon(R.drawable.status)
   .setContentIntent(PendingIntent.getActivity(this,0,new Intent(this,Main.class).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),f))
   .addAction(new Notification.Action.Builder(null,"Отключить",PendingIntent.getService(this,1,new Intent(this,Tunnel.class).setAction(END),f)).build()).build();
 }
 public int onStartCommand(Intent i,int flags,int id){
  lastId=id;if(i==null||END.equals(i.getAction())){finish("");return START_NOT_STICKY;}
  if(state!=0)return START_NOT_STICKY;state=1;detail="";int gen=++generation;
  try{startForeground(1,note("Подключение…"));queue.execute(()->start(gen));}catch(Exception e){finish("Android не разрешил запустить VPN.");}return START_NOT_STICKY;
 }
 void start(int gen){
  try{
   if(gen!=generation)return;JSONObject p=Settings.read(this);String link=Settings.link(p);boolean chain=p.optBoolean("chain")&&!link.isEmpty();
   Builder builder=new Builder().setSession("Black Proxy Plus").setMtu(1500).addAddress("198.18.0.1",32).addAddress("fd42:abcd::1",128).addRoute("0.0.0.0",0).addRoute("::",0).addDnsServer("198.18.0.2");
   Routes.apply(this,builder);
   engine=new Engine(this,link,p,chain);if(gen!=generation)return;
   File cfg=new File(getNoBackupFilesDir(),"session.yml");
   String text="tunnel:\n  mtu: 1500\n  ipv4: 198.18.0.1\n  ipv6: 'fd42:abcd::1'\nsocks5:\n  address: 127.0.0.1\n  port: "+engine.port+"\n  username: local\n  password: '"+engine.password+"'\n  udp: udp\nmapdns:\n  address: 198.18.0.2\n  port: 53\n  network: 100.64.0.0\n  netmask: 255.192.0.0\n  cache-size: 8192\n";
   try(FileOutputStream out=new FileOutputStream(cfg)){out.write(text.getBytes(StandardCharsets.UTF_8));}
   fd=builder.establish();if(fd==null)throw new IOException("Android отозвал разрешение на VPN.");
   nativeStarted=TProxyService.TProxyStartService(cfg.getAbsolutePath(),fd.getFd());Thread.sleep(200);
   if(!nativeStarted||!TProxyService.TProxyIsRunning())throw new IOException("Не удалось запустить VPN-туннель.");
   String label=link.isEmpty()?p.optString("type")+" · "+p.optString("host"):chain?"VLESS → "+p.optString("host"):"VLESS · "+new Config.Node(link).address;
   main.post(()->{if(gen==generation){detail=label;state=2;getSystemService(NotificationManager.class).notify(1,note(label));watch(gen);}});
  }catch(Exception|LinkageError e){main.post(()->{if(gen==generation)finish(e instanceof IOException?e.getMessage():"Не удалось запустить соединение.");});}
 }
 void watch(int gen){main.postDelayed(()->{if(gen!=generation||state!=2)return;if(engine!=null&&engine.alive()&&TProxyService.TProxyIsRunning())watch(gen);else finish("Сетевое ядро остановилось.");},1500);}
 void clean(){if(nativeStarted){TProxyService.TProxyStopService();nativeStarted=false;}if(fd!=null){try{fd.close();}catch(IOException ignored){}fd=null;}if(engine!=null){engine.close();engine=null;}new File(getNoBackupFilesDir(),"session.yml").delete();}
 void finish(String msg){int gen=++generation;state=3;detail=msg==null?"Соединение остановлено.":msg;queue.execute(()->{clean();main.post(()->{if(gen==generation){state=0;stopForeground(STOP_FOREGROUND_REMOVE);stopSelfResult(lastId);}});});}
 public void onRevoke(){main.post(()->finish("Android отключил VPN."));}
 public void onDestroy(){++generation;main.removeCallbacksAndMessages(null);state=0;queue.execute(this::clean);super.onDestroy();}
}
