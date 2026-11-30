package com.alohabooster;

import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.*;

/** Per-app DNS VPN. Chỉ app được allow mới có route DNS giả; dữ liệu TCP/HTTPS đi trực tiếp. */
public class DnsVpnService extends VpnService {
    public static final String ACTION_START="com.alohabooster.START", ACTION_STOP="com.alohabooster.STOP", EXTRA_PKGS="pkgs";
    public static volatile boolean running=false;
    public static volatile Set<String> allowed=Collections.emptySet();
    public static final AtomicInteger queries=new AtomicInteger(), failures=new AtomicInteger();
    private static final String DNS_IP="10.111.222.1";
    private ParcelFileDescriptor tun; private Thread reader; private ExecutorService pool; private FileOutputStream out;
    private final ConcurrentHashMap<String, CacheEntry> dnsCache = new ConcurrentHashMap<>();
    private static final class CacheEntry { final byte[] response; final long until; CacheEntry(byte[] r,long u){response=r;until=u;} }
    @Override public int onStartCommand(Intent i,int flags,int id){ if(i==null||ACTION_STOP.equals(i.getAction())){shutdown();stopSelf();return START_NOT_STICKY;} shutdown(); startTunnel(i.getStringArrayListExtra(EXTRA_PKGS)); return START_NOT_STICKY; }
    private void startTunnel(ArrayList<String> pkgs){
        Builder b=new Builder().setSession("Aloha Booster").addAddress("10.111.222.2",32).addRoute(DNS_IP,32).addDnsServer(DNS_IP).setMtu(1500).setBlocking(true);
        Set<String> ok=new HashSet<>(); if(pkgs!=null) for(String p:pkgs) try{b.addAllowedApplication(p);ok.add(p);}catch(Exception ignored){}
        if(ok.isEmpty()) { stopSelf(); return; }
        try{tun=b.establish();}catch(Exception e){tun=null;} if(tun==null){stopSelf();return;}
        allowed=Collections.unmodifiableSet(ok); queries.set(0); failures.set(0); running=true;
        pool=Executors.newFixedThreadPool(4); FileInputStream in=new FileInputStream(tun.getFileDescriptor()); out=new FileOutputStream(tun.getFileDescriptor());
        ParcelFileDescriptor mine=tun; reader=new Thread(()->loop(in,mine),"dns-reader"); reader.start();
    }
    private void loop(FileInputStream in,ParcelFileDescriptor mine){byte[] buf=new byte[32767];try{while(mine==tun){int n=in.read(buf);if(n<28)continue;if(((buf[0]>>4)&15)!=4)continue;int ihl=(buf[0]&15)*4;if((buf[9]&255)!=17||ihl+8>n)continue;if((buf[16]&255)!=10||(buf[17]&255)!=111||(buf[18]&255)!=222||(buf[19]&255)!=1)continue;int dp=((buf[ihl+2]&255)<<8)|(buf[ihl+3]&255);if(dp!=53)continue;int total=((buf[2]&255)<<8)|(buf[3]&255);if(total>n||total<ihl+8)total=n;byte[] pkt=Arrays.copyOf(buf,total);pool.execute(()->handle(pkt,ihl));}}catch(Exception ignored){}}
    private void handle(byte[] pkt,int ihl){try{byte[] q=Arrays.copyOfRange(pkt,ihl+8,pkt.length);String key=Base64.getEncoder().encodeToString(q);long now=System.currentTimeMillis();CacheEntry ce=dnsCache.get(key);byte[] r;if(ce!=null&&ce.until>now){r=ce.response;}else{r=udp(q,"1.1.1.1");if(r==null)r=udp(q,"8.8.8.8");if(r==null)r=dot(q,"1.1.1.1","cloudflare-dns.com");if(r==null)r=dot(q,"8.8.8.8","dns.google");if(r!=null&&r.length<=4096)dnsCache.put(key,new CacheEntry(r,now+60000));}if(r==null||r.length>4096){failures.incrementAndGet();return;}queries.incrementAndGet();byte[] reply=build(pkt,ihl,r);synchronized(this){if(out!=null)out.write(reply);}}catch(Exception e){failures.incrementAndGet();}}
    private byte[] dot(byte[] q,String ip,String sni){SSLSocket s=null;try{Socket raw=new Socket();if(!protect(raw))return null;raw.connect(new InetSocketAddress(ip,853),1800);SSLSocketFactory f=(SSLSocketFactory)SSLSocketFactory.getDefault();s=(SSLSocket)f.createSocket(raw,sni,853,true);SSLParameters sp=s.getSSLParameters();sp.setServerNames(Collections.singletonList(new SNIHostName(sni)));s.setSSLParameters(sp);s.setSoTimeout(2500);s.startHandshake();OutputStream o=s.getOutputStream();o.write((q.length>>8)&255);o.write(q.length&255);o.write(q);o.flush();InputStream in=s.getInputStream();int a=in.read(),b=in.read();if(a<0||b<0)return null;int len=(a<<8)|b;byte[] r=in.readNBytes(len);return r.length==len?r:null;}catch(Exception e){return null;}finally{if(s!=null)try{s.close();}catch(Exception ignored){}}}
    private byte[] udp(byte[] q,String ip){try{DatagramSocket s=new DatagramSocket();if(!protect(s))return null;s.setSoTimeout(1200);s.send(new DatagramPacket(q,q.length,InetAddress.getByName(ip),53));byte[] b=new byte[4096];DatagramPacket p=new DatagramPacket(b,b.length);s.receive(p);return Arrays.copyOf(b,p.getLength());}catch(Exception e){return null;}}
    private byte[] build(byte[] orig,int ihl,byte[] dns){int len=28+dns.length;byte[] p=new byte[len];p[0]=0x45;p[2]=(byte)(len>>8);p[3]=(byte)len;p[6]=0x40;p[8]=64;p[9]=17;System.arraycopy(orig,16,p,12,4);System.arraycopy(orig,12,p,16,4);put16(p,10,checksum(p,0,20));put16(p,20,53);System.arraycopy(orig,ihl,p,22,2);put16(p,24,8+dns.length);System.arraycopy(dns,0,p,28,dns.length);put16(p,26,checksum(p,20,8+dns.length));return p;}
    private static int checksum(byte[] b,int off,int len){long s=0;for(int i=off;i<off+len;i+=2)s+=((b[i]&255)<<8)|((i+1<off+len)?(b[i+1]&255)<<0:0);while((s>>16)!=0)s=(s&65535)+(s>>16);return (int)(~s&65535);}
    private static void put16(byte[] b,int p,int v){b[p]=(byte)(v>>8);b[p+1]=(byte)v;}
    private void shutdown(){running=false;allowed=Collections.emptySet();ParcelFileDescriptor t=tun;tun=null;if(pool!=null){pool.shutdownNow();pool=null;}if(reader!=null){reader.interrupt();reader=null;}if(t!=null)try{t.close();}catch(IOException ignored){}out=null;}
    @Override public void onRevoke(){shutdown();stopSelf();}@Override public void onDestroy(){shutdown();super.onDestroy();}
}
