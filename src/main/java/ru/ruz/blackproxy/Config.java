package ru.ruz.blackproxy;
import org.json.*;
import java.io.*;
import java.net.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

/** Build a client configuration from individual fields; never run a downloaded configuration file. */
final class Config {
 static JSONObject obj(Object... pairs)throws JSONException{
  JSONObject o=new JSONObject();for(int i=0;i<pairs.length;i+=2)o.put((String)pairs[i],pairs[i+1]);return o;
 }
 static JSONArray array(Object... values){JSONArray a=new JSONArray();for(Object v:values)a.put(v);return a;}
 static void require(boolean ok,String msg)throws IOException{if(!ok)throw new IOException(msg);}
 static String host(String text)throws IOException{
  String s=text.trim();if(s.startsWith("[")&&s.endsWith("]"))s=s.substring(1,s.length()-1);
  require(!s.isEmpty(),"Введи адрес сервера.");
  try{if(s.contains(":")){require(s.matches("[0-9a-fA-F:.]+")&&InetAddress.getByName(s) instanceof Inet6Address,"Проверь IPv6.");return s;}
   return IDN.toASCII(s,IDN.USE_STD3_ASCII_RULES);
  }catch(Exception e){throw new IOException("Проверь адрес сервера.");}
 }
 static String decode(String s)throws Exception{return URLDecoder.decode(s.replace("+","%2B"),"UTF-8");}
 static class Node{
  final String address,uuid,network,security,sni,authority,path,pk,sid,flow,fp,mode;final int port;
  Node(String link)throws Exception{
   URI uri;try{uri=new URI(link.trim().split("#",2)[0]);}catch(Exception e){throw new IOException("Некорректная ссылка VLESS.");}
   require("vless".equalsIgnoreCase(uri.getScheme())&&uri.getHost()!=null,"Нужна ссылка vless:// с адресом сервера.");
   address=host(uri.getHost());uuid=uri.getUserInfo();require(uuid!=null&&uuid.matches("(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"),"Проверь UUID профиля.");
   port=uri.getPort()<0?443:uri.getPort();require(port>0&&port<=65535,"Некорректный порт.");
   Map<String,String> q=new HashMap<>();
   if(uri.getRawQuery()!=null)for(String field:uri.getRawQuery().split("&")){
    String[] f=field.split("=",2);require(q.put(decode(f[0]),f.length==2?decode(f[1]):"")==null,"Повтор параметра.");
   }
   String type=q.getOrDefault("type","tcp");network=type.equals("raw")?"tcp":type;security=q.getOrDefault("security","");
   boolean reality=security.equals("reality");
   require(reality&&network.equals("tcp")||security.equals("tls")&&(network.equals("xhttp")||network.equals("ws")||network.equals("tcp")),"Поддерживаются TCP/REALITY и XHTTP, WebSocket или TCP с TLS.");
   for(String k:new String[]{"insecure","allowInsecure"})require(Arrays.asList("","false","0").contains(q.getOrDefault(k,"").toLowerCase(Locale.ROOT)),"Проверка сертификата обязательна.");
   require(Arrays.asList("","none").contains(q.getOrDefault("encryption",""))&&Arrays.asList("","none").contains(q.getOrDefault("headerType","")),"Неподдерживаемый профиль.");
   require(Arrays.asList("","{}","null").contains(q.getOrDefault("extra",""))&&q.getOrDefault("ech","").isEmpty()&&q.getOrDefault("pqv","").isEmpty(),"Неподдерживаемые расширения профиля.");
   String header=q.getOrDefault("host",""),tlsName=q.getOrDefault("sni","");
   sni=host(tlsName.isEmpty()?(header.isEmpty()?address:header):tlsName);authority=host(header.isEmpty()?sni:header);
   pk=q.getOrDefault("pbk","");sid=q.getOrDefault("sid","");flow=q.getOrDefault("flow","");
   require(!reality||pk.matches("[A-Za-z0-9_-]{43}")&&sid.matches("(?i)([0-9a-f]{2}){0,8}"),"Проверь публичный ключ и short ID REALITY.");
   require(flow.isEmpty()||network.equals("tcp")&&flow.equals("xtls-rprx-vision"),"Неподдерживаемый flow.");
   fp=q.getOrDefault("fp","chrome");mode=q.getOrDefault("mode","auto");
   require(!network.equals("xhttp")||Arrays.asList("auto","stream-up","stream-one","packet-up").contains(mode),"Некорректный режим XHTTP.");
   path=q.getOrDefault("path","/");require(path.startsWith("/")&&path.length()<4096&&path.chars().noneMatch(c->c<32),"Проверь путь транспорта.");
  }
  JSONObject outbound()throws Exception{
   JSONObject stream=obj("network",network,"security",security);
   if(security.equals("reality"))stream.put("realitySettings",obj("serverName",sni,"fingerprint",fp,"password",pk,"shortId",sid));
   else stream.put("tlsSettings",obj("serverName",sni,"allowInsecure",false,"fingerprint",fp,"alpn",network.equals("ws")?array("http/1.1"):array("h2","http/1.1")));
   if(network.equals("xhttp"))stream.put("xhttpSettings",obj("host",authority,"path",path,"mode",mode));
   if(network.equals("ws"))stream.put("wsSettings",obj("host",authority,"path",path));
   return obj("tag","entry","protocol","vless","settings",obj("vnext",array(obj("address",address,"port",port,"users",array(obj("id",uuid,"encryption","none","flow",flow))))),"streamSettings",stream);
  }
 }
 static JSONObject exit(JSONObject p,boolean chain)throws Exception{
  String type=p.optString("type","HTTP"),addr=host(p.optString("host"));
  require(Arrays.asList("HTTP","HTTPS","SOCKS5").contains(type),"Выбери тип прокси.");
  int port=p.optInt("port",0);require(port>0&&port<=65535,"Введи порт от 1 до 65535.");
  String user=p.optString("user"),pw=p.optString("pass");require(user.isEmpty()==pw.isEmpty(),"Заполни оба поля авторизации.");
  JSONObject server=obj("address",addr,"port",port);if(!user.isEmpty())server.put("users",array(obj("user",user,"pass",pw)));
  JSONObject stream=obj("network","tcp");
  if(type.equals("HTTPS")){stream.put("security","tls");stream.put("tlsSettings",obj("serverName",addr,"allowInsecure",false,"alpn",array("http/1.1")));}
  if(chain)stream.put("sockopt",obj("dialerProxy","entry"));
  return obj("tag","exit","protocol",type.equals("SOCKS5")?"socks":"http","settings",obj("servers",array(server)),"streamSettings",stream);
 }
 static String make(String link,JSONObject proxy,boolean chain,int port,String secret)throws Exception{
  JSONArray out=new JSONArray();
  if(link.isEmpty()||chain)out.put(exit(proxy,!link.isEmpty()));
  if(!link.isEmpty())out.put(new Node(link).outbound());
  JSONObject inbound=obj("listen","127.0.0.1","port",port,"protocol","socks","settings",obj("auth","password","accounts",array(obj("user","local","pass",secret)),"udp",true,"ip","127.0.0.1"));
  return obj("log",obj("loglevel","none"),"inbounds",array(inbound),"outbounds",out).toString();
 }
}
