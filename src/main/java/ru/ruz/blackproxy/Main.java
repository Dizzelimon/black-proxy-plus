package ru.ruz.blackproxy;
import android.app.*;
import android.os.*;
import android.content.*;
import android.net.VpnService;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.InputType;
import android.view.*;
import android.widget.*;
import java.util.concurrent.atomic.AtomicBoolean;
import org.json.JSONObject;
import ru.ruz.blackproxy.plus.R;

public class Main extends Activity{
 static final int BG=0xff090a0b,CARD=0xff181b1a,LINE=0xff343a36,WHITE=0xfff3f6f4,MUTED=0xffa7b2ac,GREEN=0xfface9bc;
 LinearLayout root,settings,proxy,credentials;Button mode,apps,action,check,auto,auth;CheckBox chain;TextView status,detail,notice;
 Button[] protocols=new Button[3];String[] types={"HTTP","HTTPS","SOCKS5"};String type,link;boolean bs,busy,expanded;
 EditText host,port,user,password;AtomicBoolean cancel;JSONObject values;
 final Handler h=new Handler(Looper.getMainLooper());int prev=-1;String prevDetail="";
 final Runnable tick=new Runnable(){public void run(){if(prev!=Tunnel.state||!prevDetail.equals(Tunnel.detail))refresh();h.postDelayed(this,350);}};
 int dp(int v){return Math.round(v*getResources().getDisplayMetrics().density);}
 LinearLayout column(){LinearLayout b=new LinearLayout(this);b.setOrientation(1);return b;}
 void add(LinearLayout l,View v,int margin){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.topMargin=dp(margin);l.addView(v,p);}
 GradientDrawable bg(int c,int border){GradientDrawable d=new GradientDrawable();d.setColor(c);d.setCornerRadius(dp(12));if(border!=0)d.setStroke(dp(1),border);return d;}
 TextView text(String s,int size,int c){TextView v=new TextView(this);v.setText(s);v.setTextSize(size);v.setTextColor(c);return v;}
 Button button(String s){Button b=new Button(this);b.setAllCaps(false);b.setText(s);b.setTextSize(15);b.setTextColor(WHITE);b.setBackground(bg(CARD,LINE));b.setMinHeight(dp(48));b.setMinimumWidth(0);b.setMinWidth(0);b.setStateListAnimator(null);return b;}
 EditText field(LinearLayout box,String label,String hint,int flags,String value){add(box,text(label,13,MUTED),9);EditText v=new EditText(this);v.setSingleLine(true);v.setInputType(flags);v.setContentDescription(label);v.setText(value);v.setHint(hint);v.setTextColor(WHITE);v.setTextSize(16);v.setHintTextColor(MUTED);v.setSaveEnabled(false);v.setPadding(dp(12),dp(6),dp(12),dp(6));v.setMinHeight(dp(46));v.setBackground(bg(0xff111412,LINE));add(box,v,4);return v;}
 String def(String s){return "SOCKS5".equals(s)?"1080":"HTTPS".equals(s)?"443":"8080";}
 protected void onCreate(Bundle b){super.onCreate(b);String warning="";
  try{values=Settings.read(this);Object retained=getLastNonConfigurationInstance();if(retained instanceof String)values=new JSONObject((String)retained);}catch(Exception e){values=new JSONObject();warning="Не удалось прочитать профиль. Введи параметры заново.";}
  type=values.optString("type","HTTP");bs=values.optBoolean("bs");link=values.optString("link");
  ScrollView sc=new ScrollView(this);sc.setBackgroundColor(BG);setContentView(sc);root=column();root.setFocusableInTouchMode(true);root.setPadding(dp(19),dp(20),dp(19),dp(24));sc.addView(root);
  LinearLayout brand=new LinearLayout(this);brand.setGravity(Gravity.CENTER_VERTICAL);ImageView logo=new ImageView(this);logo.setImageResource(R.drawable.logo);brand.addView(logo,dp(40),dp(40));TextView title=text("  Black Proxy Plus",26,WHITE);title.setTypeface(Typeface.DEFAULT_BOLD);brand.addView(title);add(root,brand,0);
  LinearLayout card=column();card.setPadding(dp(16),dp(13),dp(16),dp(14));card.setBackground(bg(CARD,LINE));add(root,card,16);add(card,text("СОЕДИНЕНИЕ",11,MUTED),0);
  status=text("",23,WHITE);add(card,status,4);detail=text("",13,MUTED);add(card,detail,3);
  settings=column();add(root,settings,4);mode=button("");add(settings,mode,10);mode.setOnClickListener(v->selectMode());
  auto=button("Подобрать бесплатный VLESS");add(settings,auto,7);auto.setOnClickListener(v->search());
  chain=new CheckBox(this);chain.setText("Использовать мой прокси после VLESS");chain.setChecked(values.optBoolean("chain"));add(settings,chain,4);chain.setOnCheckedChangeListener((v,on)->{if(on)feedback("Для прокси с паролем лучше HTTPS: участок от VLESS до обычного HTTP/SOCKS5 не зашифрован.");refresh();});
  proxy=column();add(settings,proxy,3);LinearLayout tabs=new LinearLayout(this);add(proxy,tabs,3);
  for(int n=0;n<types.length;n++){String t=types[n];Button tab=button(t);protocols[n]=tab;tabs.addView(tab,new LinearLayout.LayoutParams(0,-2,1));tab.setOnClickListener(v->{if(port.getText().toString().equals(def(type)))port.setText(def(t));type=t;refresh();});}
  LinearLayout address=new LinearLayout(this),left=column(),right=column();address.addView(left,new LinearLayout.LayoutParams(0,-2,2.3f));LinearLayout.LayoutParams rp=new LinearLayout.LayoutParams(0,-2,1);rp.leftMargin=dp(8);address.addView(right,rp);add(proxy,address,0);
  host=field(left,"Адрес","IP или домен",17,values.optString("host"));port=field(right,"Порт","8080",2,values.optString("port",def(type)));
  auth=button("");add(proxy,auth,8);credentials=column();add(proxy,credentials,0);user=field(credentials,"Логин","Имя пользователя",1,values.optString("user"));password=field(credentials,"Пароль","Пароль прокси",129,values.optString("pass"));expanded=user.length()>0;auth.setOnClickListener(v->{expanded=!expanded;refresh();});
  apps=button("");add(settings,apps,8);apps.setOnClickListener(v->Routes.show(this));
  notice=text("",14,GREEN);add(root,notice,7);feedback(warning);
  action=button("");add(root,action,10);action.setOnClickListener(v->toggle());
  check=button("Проверить соединение");add(root,check,6);check.setOnClickListener(v->test());refresh();
 }
 void feedback(String s){notice.setText(s);notice.setVisibility(s==null||s.isEmpty()?8:0);}
 void enable(View v,boolean b){v.setEnabled(b);if(v instanceof ViewGroup){ViewGroup g=(ViewGroup)v;for(int n=0;n<g.getChildCount();n++)enable(g.getChildAt(n),b);}}
 void refresh(){int s=Tunnel.state;prev=s;prevDetail=Tunnel.detail;
  status.setText(s==0?"Отключено":s==1?"Подключение…":s==2?"Туннель включён":"Отключение…");status.setTextColor(s==2?GREEN:WHITE);
  detail.setText(Tunnel.detail.isEmpty()?(bs?"Через сервер VLESS":"HTTP, HTTPS или SOCKS5"):Tunnel.detail);
  mode.setText(bs?"Режим БС · VLESS":"Режим · обычный прокси");chain.setVisibility(bs?0:8);proxy.setVisibility(!bs||chain.isChecked()?0:8);
  for(int n=0;n<types.length;n++){boolean active=types[n].equals(type);protocols[n].setBackground(bg(active?0xff304735:CARD,LINE));protocols[n].setTextColor(active?GREEN:MUTED);}
  credentials.setVisibility(expanded?0:8);auth.setText(expanded?"−  Логин и пароль":"+  Логин и пароль");
  apps.setText(Routes.only(this)?"Приложения · выбрано "+Routes.saved(this).size():"Приложения · все");
  enable(settings,s==0&&!busy);action.setEnabled(s!=3&&!busy);action.setText(s==0?"Подключить":s==1?"Отменить":"Отключить");action.setTextColor(s==0?BG:WHITE);action.setBackground(bg(s==0?GREEN:CARD,0));check.setVisibility(s==0?0:8);check.setEnabled(!busy);
 }
 JSONObject form()throws Exception{return Config.obj("bs",bs,"link",link,"chain",chain.isChecked(),"type",type,"host",host.getText().toString().trim(),"port",port.getText().toString().trim(),"user",user.getText().toString(),"pass",password.getText().toString());}
 void selectMode(){new AlertDialog.Builder(this).setTitle("Режим подключения").setItems(new String[]{"HTTP / HTTPS / SOCKS5","БС · свой VLESS","БС · подобрать бесплатный VLESS"},(d,n)->{if(n==2){search();return;}if(n==0){bs=false;persist();refresh();return;}
   EditText input=new EditText(this);input.setSingleLine();input.setInputType(129);input.setSaveEnabled(false);input.setHint("vless://…");input.setText(link);
   AlertDialog dlg=new AlertDialog.Builder(this).setTitle("Профиль VLESS").setView(input).setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
   dlg.setOnShowListener(x->dlg.getButton(-1).setOnClickListener(v->{try{String t=input.getText().toString().trim();new Config.Node(t);link=t;bs=true;persist();refresh();dlg.dismiss();}catch(Exception e){input.setError(e.getMessage());}}));dlg.show();
  }).show();}
 void persist(){try{Settings.save(this,form());}catch(Exception e){feedback("Не удалось сохранить профиль.");}}
 JSONObject validated()throws Exception{JSONObject p=form();if(bs&&link.isEmpty())throw new java.io.IOException("Подбери или добавь VLESS.");Config.make(Settings.link(p),p,p.optBoolean("chain")&&bs,12345,"test");Settings.save(this,p);return p;}
 void toggle(){if(Tunnel.state!=0){startService(new Intent(this,Tunnel.class).setAction(Tunnel.END));return;}try{validated();feedback("");Intent req=VpnService.prepare(this);if(req==null)startForegroundService(new Intent(this,Tunnel.class));else startActivityForResult(req,5);}catch(Exception e){feedback(e.getMessage());}}
 protected void onActivityResult(int req,int result,Intent data){super.onActivityResult(req,result,data);if(req==5){if(result==RESULT_OK)startForegroundService(new Intent(this,Tunnel.class));else feedback("Разрешение на VPN не получено.");}}
 void test(){try{final JSONObject p=validated();busy=true;refresh();feedback("Проверяю HTTPS через выбранный маршрут…");new Thread(()->{boolean ok=false;try(Engine e=new Engine(this,Settings.link(p),p,bs&&p.optBoolean("chain"))){e.probe("example.com",9000);ok=true;}catch(Exception ignored){}final boolean good=ok;
   runOnUiThread(()->{if(!isDestroyed()){busy=false;feedback(good?"example.com ответил через выбранный маршрут.":"Нет ответа через выбранный маршрут. Проверь сервер, порт и авторизацию.");refresh();}});}).start();}catch(Exception e){feedback(e.getMessage());}}
 void search(){if(busy||Tunnel.state!=0)return;AtomicBoolean stop=new AtomicBoolean();cancel=stop;busy=true;refresh();
  ProgressDialog d=new ProgressDialog(this);d.setTitle("Бесплатный VLESS");d.setMessage("Проверяю доступность каталогов…");d.setCancelable(true);d.setButton(-2,"Остановить",(x,n)->stop.set(true));d.setOnCancelListener(x->stop.set(true));d.show();
  new Thread(()->{String winner=null,msg=null;try{winner=Catalog.pick(this,stop,t->runOnUiThread(()->{if(!isDestroyed()&&d.isShowing())d.setMessage(t);}));}catch(Exception e){msg=e.getMessage();}
   final String found=winner,error=msg;runOnUiThread(()->{if(isDestroyed())return;d.dismiss();busy=false;
    if(stop.get())feedback("Поиск остановлен.");else if(found!=null){link=found;bs=true;try{Settings.save(this,form());feedback("VLESS проверен и сохранён. Теперь можно подключаться.");}catch(Exception e){feedback("Профиль найден, но сохранить его не удалось.");}}else feedback(error==null?"Рабочий сервер не найден.":error);refresh();});}).start();
 }
 public Object onRetainNonConfigurationInstance(){try{return form().toString();}catch(Exception e){return null;}}
 protected void onResume(){super.onResume();h.post(tick);}protected void onPause(){h.removeCallbacks(tick);super.onPause();}protected void onDestroy(){if(cancel!=null)cancel.set(true);super.onDestroy();}
}
