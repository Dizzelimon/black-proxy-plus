package ru.ruz.blackproxy;
import android.content.Context;
import android.os.SystemClock;
import java.io.*;
import java.net.*;
import java.util.*;
import javax.net.ssl.*;
import java.nio.charset.StandardCharsets;
import org.json.JSONObject;

/** The child inherits the application's excluded UID. Its only inbound is authenticated loopback. */
final class Engine implements AutoCloseable{
 final int port;final String password=UUID.randomUUID().toString();private final Process child;
 Engine(Context c,String link,JSONObject proxy,boolean chain)throws Exception{
  try(ServerSocket socket=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){port=socket.getLocalPort();}
  String cfg=Config.make(link,proxy,chain,port,password);
  File bin=new File(c.getApplicationInfo().nativeLibraryDir,"libxray.so");
  ProcessBuilder pb=new ProcessBuilder(bin.getAbsolutePath(),"run","-format","json","-c","stdin:");
  pb.redirectErrorStream(true);pb.redirectOutput(new File("/dev/null"));child=pb.start();
  try{
   try(OutputStream out=child.getOutputStream()){out.write(cfg.getBytes(StandardCharsets.UTF_8));}
   long end=SystemClock.elapsedRealtime()+6500;
   while(SystemClock.elapsedRealtime()<end&&child.isAlive()){
    try(Socket socket=local(700)){return;}catch(IOException e){Thread.sleep(60);}
   }
   throw new IOException("Ядро не запустилось. Проверь профиль сервера.");
  }catch(Exception e){close();throw e;}
 }
 private Socket local(int timeout)throws IOException{
  Socket s=new Socket();try{
   s.connect(new InetSocketAddress("127.0.0.1",port),timeout);s.setSoTimeout(timeout);
   DataInputStream in=new DataInputStream(s.getInputStream());DataOutputStream o=new DataOutputStream(s.getOutputStream());
   o.write(new byte[]{5,1,2});if(in.readUnsignedShort()!=1282)throw new IOException("Нет ответа локального SOCKS5.");
   o.writeByte(1);o.writeByte(5);o.writeBytes("local");o.writeByte(password.length());o.writeBytes(password);
   if(in.readUnsignedShort()!=256)throw new IOException("Ошибка авторизации локального SOCKS5.");return s;
  }catch(IOException e){s.close();throw e;}
 }
 boolean alive(){return child.isAlive();}
 void probe(String host,int timeout)throws IOException{
  try(Socket s=local(timeout)){
   DataOutputStream o=new DataOutputStream(s.getOutputStream());DataInputStream i=new DataInputStream(s.getInputStream());
   byte[] name=host.getBytes(StandardCharsets.US_ASCII);o.write(new byte[]{5,1,0,3,(byte)name.length});o.write(name);o.writeShort(443);
   if(i.readUnsignedShort()!=1280)throw new IOException("Сервер отклонил подключение.");i.readByte();int atyp=i.readUnsignedByte();
   if(atyp!=1&&atyp!=3&&atyp!=4)throw new IOException("Некорректный ответ сервера.");i.readFully(new byte[(atyp==1?4:atyp==4?16:i.readUnsignedByte())+2]);
   try(SSLSocket tls=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(s,host,443,true)){
    SSLParameters p=tls.getSSLParameters();p.setEndpointIdentificationAlgorithm("HTTPS");tls.setSSLParameters(p);tls.setSoTimeout(timeout);tls.startHandshake();
    tls.getOutputStream().write(("HEAD / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
    byte[] status=new byte[12];new DataInputStream(tls.getInputStream()).readFully(status);
    if(!new String(status,StandardCharsets.US_ASCII).matches("HTTP/1\\.[01] [23][0-9]{2}"))throw new IOException("Проверочный сайт не подтвердил соединение.");
   }
  }
 }
 public void close(){child.destroy();try{if(!child.waitFor(500,java.util.concurrent.TimeUnit.MILLISECONDS))child.destroyForcibly();}catch(InterruptedException e){child.destroyForcibly();Thread.currentThread().interrupt();}}
}
