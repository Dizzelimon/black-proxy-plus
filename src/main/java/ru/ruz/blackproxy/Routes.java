package ru.ruz.blackproxy;
import android.app.*;
import android.content.*;
import android.content.pm.*;
import android.net.VpnService;
import android.text.*;
import android.view.*;
import android.widget.*;
import java.io.IOException;
import java.util.*;
final class Routes{
 static Set<String> saved(Context c){return new HashSet<>(Settings.prefs(c).getStringSet("apps",Collections.emptySet()));}
 static boolean only(Context c){return Settings.prefs(c).getBoolean("only",false);}
 static void apply(Context c,VpnService.Builder b)throws Exception{
  if(!only(c)){b.addDisallowedApplication(c.getPackageName());return;}
  int count=0;for(String id:saved(c)){if(id.equals(c.getPackageName()))continue;try{c.getPackageManager().getApplicationInfo(id,0);b.addAllowedApplication(id);count++;}catch(PackageManager.NameNotFoundException ignored){}}
  if(count==0)throw new IOException("Выбери хотя бы одно установленное приложение.");
 }
 static void show(Main a){
  ProgressDialog loading=ProgressDialog.show(a,null,"Загружаю приложения…",true,true);
  new Thread(()->{List<String[]> apps=new ArrayList<>();PackageManager pm=a.getPackageManager();
   try{for(ApplicationInfo app:pm.getInstalledApplications(0))if(app.enabled&&!app.packageName.equals(a.getPackageName())&&pm.checkPermission("android.permission.INTERNET",app.packageName)==0)apps.add(new String[]{app.loadLabel(pm).toString(),app.packageName});apps.sort((x,y)->x[0].compareToIgnoreCase(y[0]));}
   catch(RuntimeException e){a.runOnUiThread(()->{if(!a.isDestroyed()){loading.dismiss();a.feedback("Не удалось прочитать список приложений.");}});return;}
   a.runOnUiThread(()->{if(a.isDestroyed()||!loading.isShowing())return;loading.dismiss();edit(a,apps);});
  }).start();
 }
 static void edit(Main a,List<String[]> apps){
  Set<String> chosen=saved(a);Set<String> installed=new HashSet<>();for(String[] row:apps)installed.add(row[1]);chosen.retainAll(installed);
  LinearLayout box=a.column();box.setPadding(a.dp(16),0,a.dp(16),0);
  Switch toggle=new Switch(a);toggle.setText("Только выбранные");toggle.setChecked(only(a));box.addView(toggle);
  EditText search=new EditText(a);search.setSingleLine();search.setHint("Найти приложение");box.addView(search);
  ListView list=new ListView(a);box.addView(list,-1,Math.min(a.dp(340),a.getResources().getDisplayMetrics().heightPixels/2));
  ArrayList<String[]> visible=new ArrayList<>();BaseAdapter adapter=new BaseAdapter(){
   public int getCount(){return visible.size();}public Object getItem(int n){return visible.get(n);}public long getItemId(int n){return n;}
   public View getView(int n,View old,ViewGroup p){CheckedTextView v=old==null?(CheckedTextView)a.getLayoutInflater().inflate(android.R.layout.simple_list_item_multiple_choice,p,false):(CheckedTextView)old;String[] e=visible.get(n);v.setSingleLine(false);v.setTextSize(14);v.setText(e[0]+"\n"+e[1]);v.setChecked(chosen.contains(e[1]));return v;}
  };list.setAdapter(adapter);
  Runnable update=()->{String q=search.getText().toString().toLowerCase(Locale.ROOT);visible.clear();for(String[] e:apps)if((e[0]+" "+e[1]).toLowerCase(Locale.ROOT).contains(q))visible.add(e);adapter.notifyDataSetChanged();list.setVisibility(toggle.isChecked()?0:8);search.setVisibility(toggle.isChecked()?0:8);};
  toggle.setOnCheckedChangeListener((v,b)->update.run());search.addTextChangedListener(new TextWatcher(){public void beforeTextChanged(CharSequence s,int p,int c,int f){}public void onTextChanged(CharSequence s,int p,int b,int n){update.run();}public void afterTextChanged(Editable e){}});
  list.setOnItemClickListener((p,v,n,id)->{String pkg=visible.get(n)[1];if(!chosen.add(pkg))chosen.remove(pkg);adapter.notifyDataSetChanged();});update.run();
  AlertDialog d=new AlertDialog.Builder(a).setTitle("Через прокси").setView(box).setPositiveButton("Сохранить",null).setNegativeButton("Отмена",null).create();d.setOnShowListener(x->d.getButton(-1).setOnClickListener(v->{if(toggle.isChecked()&&chosen.isEmpty()){Toast.makeText(a,"Отметь хотя бы одно приложение",0).show();return;}Settings.prefs(a).edit().putBoolean("only",toggle.isChecked()).putStringSet("apps",new HashSet<>(chosen)).apply();d.dismiss();a.refresh();}));d.show();
 }
}
