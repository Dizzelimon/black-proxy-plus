package ru.ruz.blackproxy;
import android.content.Context;
import android.os.SystemClock;
import android.util.AtomicFile;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONObject;
final class Catalog {
 static final String[] sources={
  "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt",
  "https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/vless.txt"};
 interface Progress{void update(String text);}
 static List<String> parse(InputStream in)throws IOException{
  ByteArrayOutputStream b=new ByteArrayOutputStream();int n;byte[] buf=new byte[8192];
  while((n=in.read(buf))!=-1){if(b.size()+n>2097152)throw new IOException("Слишком большой каталог.");b.write(buf,0,n);}
  String content=new String(b.toByteArray(),StandardCharsets.UTF_8);
  if(!content.contains("vless://"))try{content=new String(Base64.getMimeDecoder().decode(content),StandardCharsets.UTF_8);}catch(IllegalArgumentException ignored){}
  List<String> result=new ArrayList<>();Set<String> seen=new HashSet<>();
  for(String line:content.split("\n")){
   if(!line.startsWith("vless://")||line.length()>8192)continue;String link=line.split("#",2)[0].trim();
   try{Config.Node p=new Config.Node(link);if(seen.add(p.address+":"+p.port+"/"+p.sni))result.add(link);}catch(Exception ignored){}
   if(result.size()==400)break;
  }return result;
 }
 static boolean publicIP(InetAddress a){
  if(a.isAnyLocalAddress()||a.isLoopbackAddress()||a.isLinkLocalAddress()||a.isSiteLocalAddress()||a.isMulticastAddress())return false;
  byte[] b=a.getAddress();int x=b[0]&255,y=b[1]&255,z=b[2]&255;
  if(b.length==16)return (x&224)==32&&!(x==32&&y==1&&z==13&&(b[3]&255)==184);
  return x>0&&x<224&&!(x==100&&y>=64&&y<128)&&!(x==198&&(y==18||y==19||y==51&&z==100))&&!(x==192&&y==0)&&!(x==203&&y==0&&z==113);
 }
 static String pin(String link)throws Exception{
  Config.Node p=new Config.Node(link);
  if((!p.address.contains(".")&&!p.address.contains(":"))||p.address.endsWith(".local")||p.address.endsWith(".localhost"))throw new IOException();
  InetAddress address=null;for(InetAddress a:InetAddress.getAllByName(p.address))if(publicIP(a)&&(address==null||a instanceof Inet4Address))address=a;
  if(address==null)throw new IOException();String ip=address.getHostAddress();if(ip.contains(":"))ip="["+ip+"]";
  List<String> fields=new ArrayList<>();for(String q:new URI(link).getRawQuery().split("&"))if(!Config.decode(q.split("=",2)[0]).equals("sni"))fields.add(q);
  fields.add("sni="+URLEncoder.encode(p.sni,"UTF-8"));
  return "vless://"+p.uuid+"@"+ip+":"+p.port+"?"+String.join("&",fields);
 }
 static List<String> get(String url)throws IOException{
  HttpsURLConnection h=(HttpsURLConnection)new URL(url).openConnection();h.setConnectTimeout(3500);h.setReadTimeout(4500);h.setInstanceFollowRedirects(false);
  try{if(h.getResponseCode()!=200)throw new IOException();try(InputStream in=h.getInputStream()){return parse(in);}}finally{h.disconnect();}
 }
 static String pick(Context c,AtomicBoolean cancelled,Progress progress)throws Exception{
  List<List<String>> groups=new ArrayList<>();List<String> fresh=new ArrayList<>();AtomicFile cache=new AtomicFile(new File(c.getNoBackupFilesDir(),"public-catalog"));
  progress.update("Обновляю бесплатные списки…");
  for(String url:sources){if(cancelled.get())return null;try{List<String> list=get(url);Collections.shuffle(list);groups.add(list);fresh.addAll(list);}catch(IOException ignored){}}
  if(!fresh.isEmpty()){FileOutputStream out=null;try{out=cache.startWrite();out.write(String.join("\n",fresh).getBytes(StandardCharsets.UTF_8));cache.finishWrite(out);}catch(IOException e){if(out!=null)cache.failWrite(out);}}
  else try(InputStream in=cache.openRead()){List<String> list=parse(in);Collections.shuffle(list);groups.add(list);}catch(IOException ignored){}
  try(InputStream in=c.getAssets().open("bootstrap.txt")){List<String> list=parse(in);Collections.shuffle(list);groups.add(list);}
  Set<String> candidates=new LinkedHashSet<>();for(int i=0;i<400;i++)for(List<String> list:groups)if(i<list.size())candidates.add(list.get(i));
  long deadline=SystemClock.elapsedRealtime()+105000L;int tries=0;
  for(String item:candidates){
   if(cancelled.get())return null;if(tries>=20||SystemClock.elapsedRealtime()>deadline)break;
   try{String pinned=pin(item);tries++;progress.update("Проверяю сервер "+tries+" из "+Math.min(20,candidates.size())+"…");
    try(Engine engine=new Engine(c,pinned,new JSONObject(),false)){engine.probe("example.com",4800);}
    if(!cancelled.get())return pinned;
   }catch(Exception ignored){}
  }
  if(cancelled.get())return null;throw new IOException("Рабочий VLESS не найден. Проверено серверов: "+tries+". Попробуй ещё раз или обнови список по Wi-Fi.");
 }
}
