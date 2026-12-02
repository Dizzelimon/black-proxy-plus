package ru.ruz.blackproxy;
import android.content.*;
import android.security.keystore.*;
import java.security.KeyStore;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import java.util.Base64;
import java.nio.charset.StandardCharsets;
import org.json.*;

final class Settings{
 static SharedPreferences prefs(Context c){return c.getSharedPreferences("settings",0);}
 static SecretKey key()throws Exception{
  String a="blackproxy.plus.profile";KeyStore k=KeyStore.getInstance("AndroidKeyStore");k.load(null);
  if(k.containsAlias(a))return (SecretKey)k.getKey(a,null);
  KeyGenerator g=KeyGenerator.getInstance("AES","AndroidKeyStore");g.init(new KeyGenParameterSpec.Builder(a,3).setBlockModes("GCM").setEncryptionPaddings("NoPadding").build());return g.generateKey();
 }
 static synchronized JSONObject read(Context c)throws Exception{
  String value=prefs(c).getString("profile","");if(value.isEmpty())return new JSONObject();
  String[] t=value.split("\\.");Cipher cp=Cipher.getInstance("AES/GCM/NoPadding");cp.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,Base64.getDecoder().decode(t[0])));
  return new JSONObject(new String(cp.doFinal(Base64.getDecoder().decode(t[1])),StandardCharsets.UTF_8));
 }
 static synchronized void save(Context c,JSONObject j)throws Exception{
  Cipher cp=Cipher.getInstance("AES/GCM/NoPadding");cp.init(Cipher.ENCRYPT_MODE,key());
  String encoded=Base64.getEncoder().encodeToString(cp.getIV())+"."+Base64.getEncoder().encodeToString(cp.doFinal(j.toString().getBytes(StandardCharsets.UTF_8)));
  prefs(c).edit().putString("profile",encoded).apply();
 }
 static String link(JSONObject p){return p.optBoolean("bs")?p.optString("link"):"";}
}
