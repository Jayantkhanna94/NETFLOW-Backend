package com.netflow;

import com.sun.net.httpserver.*;
import java.io.*;import java.net.*;import java.nio.charset.StandardCharsets;import java.time.*;import java.util.*;import java.util.concurrent.*;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

/** REST API for the React client. Uses Java's built-in HttpServer and the same JDBC services as the CLI. */
final class ApiServer {
 private final Repository repo; private final AuthService auth; private final DeviceService devices; private final ResourceService resources; private final IncidentService incidents; private final UserService users; private final NetworkService network; private final TrafficService traffic; private final ReportService reports; private final LocalMetricsService localMetrics=new LocalMetricsService();
 private final Map<String,Integer> sessions=new ConcurrentHashMap<>();
 ApiServer(Repository r){repo=r;auth=new AuthService(r);devices=new DeviceService(r);resources=new ResourceService(r);incidents=new IncidentService(r);users=new UserService(r,auth);network=new NetworkService(r);traffic=new TrafficService(r);reports=new ReportService(r,network,java.nio.file.Path.of("reports"));}
 void start(int port)throws IOException{HttpServer s=HttpServer.create(new InetSocketAddress(port),0);s.createContext("/api",this::handle);s.setExecutor(Executors.newCachedThreadPool());s.start();System.out.println("NetFlow REST API listening at http://localhost:"+port+"/api");}
 private void handle(HttpExchange x)throws IOException{headers(x);try{if(x.getRequestMethod().equals("OPTIONS")){send(x,204,null);return;}String path=x.getRequestURI().getPath().substring(4);String method=x.getRequestMethod();Map<String,Object>b=body(x);User u=null;
  if(path.equals("/health")&&method.equals("GET")){send(x,200,Map.of("status","ok","service","NetFlow API"));return;}
  if(path.equals("/auth/login")&&method.equals("POST")){User found=auth.login(str(b,"email"),str(b,"password")).orElseThrow(()->new SecurityException("Invalid email or password"));String token=UUID.randomUUID().toString();sessions.put(token,found.id());send(x,200,Map.of("token",token,"user",pub(found)));return;}
  if(path.equals("/auth/signup")&&method.equals("POST")){User found=auth.signup(str(b,"name"),str(b,"email"),str(b,"password"),Role.STUDENT);String token=UUID.randomUUID().toString();sessions.put(token,found.id());send(x,201,Map.of("token",token,"user",pub(found)));return;}
  if(path.equals("/auth/logout")&&method.equals("POST")){sessions.remove(token(x));send(x,200,Map.of("success",true));return;}
  if(path.equals("/monitoring/report")&&method.equals("POST")){send(x,200,agentReport(x,b));return;}
  u=require(x);
  if(path.equals("/notifications/read")&&method.equals("POST")){repo.markAllNoticesRead();send(x,200,Map.of("success",true));return;}
  if(path.equals("/notifications")&&method.equals("DELETE")){staff(u);repo.clearNotifications();send(x,204,null);return;}
  if(path.equals("/auth/me")&&method.equals("GET")){send(x,200,pub(u));return;}
  if(path.equals("/auth/profile")&&method.equals("PATCH")){User nu=users.rename(u,str(b,"name"));send(x,200,pub(nu));return;}
  if(path.equals("/dashboard")&&method.equals("GET")){NetworkSummary n=network.summary();Map<String,Object> out=new LinkedHashMap<>();out.put("network",n);out.put("devices",devices.all().stream().map(this::deviceMap).toList());out.put("notifications",repo.notices(20).stream().map(r->Map.<String,Object>of("id",r[0],"title",r[1],"read",((Integer)r[2])==1,"createdAt",r[3])).toList());out.put("openIncidents",repo.countOpenIncidents());send(x,200,out);return;}
  if(path.equals("/devices")&&method.equals("GET")){staff(u);send(x,200,devices.all().stream().map(this::deviceMap).toList());return;}
  if(path.equals("/devices")&&method.equals("POST")){admin(u);Device d=devices.add(str(b,"name"),enumValue(DeviceType.class,str(b,"type")),str(b,"ip"),str(b,"location"));if("OFFLINE".equalsIgnoreCase(str(b,"status")))d=devices.update(d,d.name(),d.type(),d.ip(),d.location(),DeviceStatus.OFFLINE);send(x,201,deviceMap(d));return;}
  if(path.matches("/devices/\\d+")){int id=lastId(path);if(method.equals("PUT")){admin(u);Device old=devices.require(id);Device d=devices.update(old,str(b,"name"),enumValue(DeviceType.class,str(b,"type")),str(b,"ip"),str(b,"location"),enumValue(DeviceStatus.class,str(b,"status")));send(x,200,deviceMap(d));return;}if(method.equals("DELETE")){admin(u);devices.delete(id);send(x,204,null);return;}}
  if(path.equals("/incidents")&&method.equals("GET")){if(u.role()==Role.STUDENT)throw new AccessDeniedException("Not permitted");send(x,200,incidents.all().stream().map(this::incidentMap).toList());return;}
  if(path.equals("/incidents")&&method.equals("POST")){if(u.role()==Role.STUDENT)throw new AccessDeniedException("Not permitted");Incident i=incidents.report(str(b,"title"),enumValue(Severity.class,str(b,"severity")),num(b,"deviceId",0),u.id());send(x,201,incidentMap(i));return;}
  if(path.matches("/incidents/\\d+")&&method.equals("PATCH")){if(u.role()==Role.STUDENT)throw new AccessDeniedException("Not permitted");Incident i=incidents.setStatus(lastId(path),enumValue(IncidentStatus.class,str(b,"status")));send(x,200,incidentMap(i));return;}
  if(path.equals("/resources")&&method.equals("GET")){send(x,200,resources.allResources().stream().map(this::resourceMap).toList());return;}
  if(path.equals("/resources")&&method.equals("POST")){admin(u);Resource r=resources.addResource(str(b,"name"),str(b,"type"),num(b,"capacity",1),str(b,"location"));send(x,201,resourceMap(r));return;}
  if(path.equals("/resources")&&method.equals("DELETE")){admin(u);resources.deleteResource(num(b,"id",0));send(x,204,null);return;}
  if(path.equals("/bookings")&&method.equals("GET")){List<Booking> list=(u.role()==Role.ADMIN||u.role()==Role.FACULTY)?resources.allBookings():resources.forUser(u.id());send(x,200,list.stream().map(this::bookingMap).toList());return;}
  if(path.equals("/bookings")&&method.equals("POST")){Booking bk=resources.book(num(b,"resourceId",0),u,LocalDate.parse(str(b,"date")),str(b,"slot"),str(b,"purpose"));send(x,201,bookingMap(bk));return;}
  if(path.matches("/bookings/\\d+/(approve|reject)")&&method.equals("POST")){if(u.role()==Role.STUDENT)throw new AccessDeniedException("Not permitted");Booking bk=resources.decide(lastId(path),path.endsWith("approve"));send(x,200,bookingMap(bk));return;}
  if(path.matches("/bookings/\\d+/cancel")&&method.equals("POST")){Booking bk=resources.cancel(lastId(path),u);send(x,200,bookingMap(bk));return;}
  if(path.equals("/monitoring/refresh")&&method.equals("POST")){staff(u);network.tick();send(x,200,Map.of("success",true,"source","ICMP reachability checks"));return;}
  if(path.equals("/monitoring/local")&&method.equals("GET")){staff(u);send(x,200,localMetrics.snapshot());return;}
  if(path.equals("/monitoring/ping")&&method.equals("POST")){staff(u);String ip=Validate.ip(str(b,"ip"));int sent=4,received=0,total=0;for(int i=0;i<sent;i++){long start=System.nanoTime();if(network.ping(ip,1200)){received++;total+=(int)Math.max(1,java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-start));}}send(x,200,Map.of("ip",ip,"sent",sent,"received",received,"lost",sent-received,"packetLoss",(sent-received)*25,"averageLatencyMs",received==0?0:total/received,"reachable",received>0));return;}
  if(path.equals("/monitoring/traffic")&&method.equals("GET")){staff(u);send(x,200,traffic.latest().stream().map(this::trafficMap).toList());return;}
  if(path.equals("/monitoring/traffic/record")&&method.equals("POST")){staff(u);send(x,201,traffic.record().stream().map(this::trafficMap).toList());return;}
  if(path.equals("/reports/summary")&&method.equals("GET")){staff(u);send(x,200,Map.of("summary",reports.summaryText(),"analytics",reports.analytics()));return;}
  if(path.equals("/users")&&method.equals("GET")){admin(u);send(x,200,users.all().stream().map(this::pub).toList());return;}
  if(path.equals("/users")&&method.equals("POST")){admin(u);User nu=users.add(str(b,"name"),str(b,"email"),str(b,"password"),enumValue(Role.class,str(b,"role")));send(x,201,pub(nu));return;}
  if(path.matches("/users/\\d+")&&method.equals("PATCH")){admin(u);int id=lastId(path);User target=users.require(id);if(b.containsKey("name"))target=users.rename(target,str(b,"name"));if(b.containsKey("role"))target=users.setRole(id,enumValue(Role.class,str(b,"role")));if(b.containsKey("active"))target=users.setActive(id,Boolean.TRUE.equals(b.get("active")),u);send(x,200,pub(target));return;}
  if(path.matches("/users/\\d+")&&method.equals("DELETE")){admin(u);int id=lastId(path);if(id==u.id())throw new IllegalStateException("You cannot delete your own account");User target=users.require(id);if(target.role()==Role.ADMIN&&!repo.hasOtherActiveAdmin(id))throw new IllegalStateException("Cannot delete the last active administrator");repo.deleteUser(id);send(x,204,null);return;}
  if(path.equals("/settings")&&method.equals("GET")){admin(u);send(x,200,repo.settings());return;}
  if(path.equals("/settings")&&method.equals("PATCH")){admin(u);Settings old=repo.settings();Settings ns=new Settings(num(b,"refreshSeconds",old.refreshSeconds()),bool(b,"notifyOffline",old.notifyOffline()),bool(b,"notifyCritical",old.notifyCritical()),num(b,"minPasswordLen",old.minPasswordLen()));repo.saveSettings(ns);send(x,200,ns);return;}
  send(x,404,Map.of("error","Endpoint not found: "+method+" "+path));
 }catch(AgentDisabledException e){send(x,503,Map.of("error",safe(e)));}catch(AccessDeniedException e){send(x,403,Map.of("error",safe(e)));}catch(SecurityException e){send(x,401,Map.of("error",safe(e)));}catch(IllegalArgumentException e){send(x,400,Map.of("error",safe(e)));}catch(IllegalStateException e){send(x,409,Map.of("error",safe(e)));}catch(Exception e){e.printStackTrace();send(x,500,Map.of("error",safe(e)));}finally{x.close();}}
 private void headers(HttpExchange x){String origin=x.getRequestHeaders().getFirst("Origin");x.getResponseHeaders().set("Access-Control-Allow-Origin",origin!=null&&origin.matches("^http://(localhost|127\\.0\\.0\\.1)(:\\d+)?$")?origin:"http://localhost:5173");x.getResponseHeaders().set("Vary","Origin");x.getResponseHeaders().set("Access-Control-Allow-Methods","GET,POST,PUT,PATCH,DELETE,OPTIONS");x.getResponseHeaders().set("Access-Control-Allow-Headers","Content-Type,Authorization,X-Agent-Token");x.getResponseHeaders().set("Content-Type","application/json; charset=utf-8");}
 private void send(HttpExchange x,int status,Object data)throws IOException{byte[] bytes=data==null?new byte[0]:Json.stringify(data).getBytes(StandardCharsets.UTF_8);x.sendResponseHeaders(status,bytes.length==0?-1:bytes.length);if(bytes.length>0)x.getResponseBody().write(bytes);}
 @SuppressWarnings("unchecked") private Map<String,Object> body(HttpExchange x)throws IOException{String s=new String(x.getRequestBody().readAllBytes(),StandardCharsets.UTF_8);Object o=Json.parse(s);return o instanceof Map<?,?>?(Map<String,Object>)o:new HashMap<>();}
 private String token(HttpExchange x){String h=x.getRequestHeaders().getFirst("Authorization");return h!=null&&h.startsWith("Bearer ")?h.substring(7):"";}
 private User require(HttpExchange x){Integer id=sessions.get(token(x));User u=id==null?null:repo.findUser(id).orElse(null);if(u==null||!u.active()){sessions.remove(token(x));throw new SecurityException("Please log in again");}return u;}
 private void staff(User u){if(u.role()==Role.STUDENT)throw new AccessDeniedException("Staff access required");}
 private void admin(User u){if(u.role()!=Role.ADMIN)throw new AccessDeniedException("Administrator access required");}
 private Map<String,Object> pub(User u){return Map.of("id",u.id(),"name",u.name(),"email",u.email(),"role",u.role().name(),"active",u.active());}
 private Map<String,Object> deviceMap(Device d){return Map.of("id",d.id(),"name",d.name(),"type",d.type().name(),"ip",d.ip(),"location",d.location(),"status",d.status().name(),"cpu",d.cpu(),"mem",d.mem(),"latencyMs",d.latencyMs(),"packetLoss",d.packetLoss());}
 private Map<String,Object> incidentMap(Incident i){return Map.of("id",i.id(),"title",i.title(),"severity",i.severity().name(),"status",i.status().name(),"deviceId",i.deviceId(),"device",repo.findDevice(i.deviceId()).map(Device::name).orElse("General Network"),"reportedBy",i.reportedBy(),"createdAt",i.createdAt().toString(),"resolvedAt",i.resolvedAt()==null?"":i.resolvedAt().toString());}
 private Map<String,Object> resourceMap(Resource r){return Map.of("id",r.id(),"name",r.name(),"type",r.type(),"category",r.type(),"capacity",r.capacity(),"location",r.location(),"status","Available");}
 private Map<String,Object> bookingMap(Booking b){Resource r=resources.requireResource(b.resourceId());String ownerName=repo.findUser(b.userId()).map(User::name).orElse("(deleted user)");return Map.of("id",b.id(),"resourceId",b.resourceId(),"resource",r.name(),"userId",b.userId(),"user",ownerName,"date",b.date().toString(),"slot",b.slot(),"time",b.slot(),"purpose",b.purpose(),"status",b.status().name());}
 private Map<String,Object> trafficMap(TrafficSample t){return Map.of("id",t.id(),"deviceId",t.deviceId(),"mbpsIn",t.mbpsIn(),"mbpsOut",t.mbpsOut(),"sampledAt",t.sampledAt().toString());}
 private static String str(Map<String,Object>m,String k){Object v=m.get(k);return v==null?"":String.valueOf(v);}private static int num(Map<String,Object>m,String k,int d){Object v=m.get(k);return v instanceof Number n?n.intValue():d;}private static boolean bool(Map<String,Object>m,String k,boolean d){Object v=m.get(k);return v instanceof Boolean b?b:d;}private static int lastId(String p){String[] a=p.split("/");for(int i=a.length-1;i>=0;i--)try{return Integer.parseInt(a[i]);}catch(Exception ignored){}throw new IllegalArgumentException("Invalid id");}
 private static <E extends Enum<E>> E enumValue(Class<E> c,String v){String n=v.toUpperCase().replace(' ','_');if(n.equals("ACCESSPOINT"))n="ACCESS_POINT";return Enum.valueOf(c,n);}
 private static final class AgentDisabledException extends RuntimeException{private static final long serialVersionUID=1L;AgentDisabledException(String m){super(m);}}

 /** A monitored computer reports its own CPU, memory and network speed (see Agent.java). Protected by a shared token, not by a login. */
 private Map<String,Object> agentReport(HttpExchange x,Map<String,Object> b){
  String expected=System.getenv().getOrDefault("NETFLOW_AGENT_TOKEN","");
  if(expected.isBlank())throw new AgentDisabledException("Agent reporting is switched off. Set NETFLOW_AGENT_TOKEN before starting the backend.");
  String given=x.getRequestHeaders().getFirst("X-Agent-Token");
  if(given==null||!java.security.MessageDigest.isEqual(given.getBytes(StandardCharsets.UTF_8),expected.getBytes(StandardCharsets.UTF_8)))throw new SecurityException("Invalid agent token");
  Set<String> ips=new HashSet<>();
  if(b.get("ips") instanceof List<?> list)for(Object o:list)ips.add(String.valueOf(o));
  Device device=repo.devices().stream().filter(d->ips.contains(d.ip())).findFirst().orElseThrow(()->new IllegalArgumentException("No registered device uses any of these IP addresses: "+ips+". Add the computer under Devices first."));
  int cpu=percent(b.get("cpu")),mem=percent(b.get("mem"));
  Device updated=device.withMetrics(cpu,mem,device.latencyMs(),device.packetLoss(),DeviceStatus.ONLINE);
  String msg=network.changeMessage(device,updated,repo.settings());
  repo.updateMetrics(List.of(updated));
  if(msg!=null)repo.notify(msg);
  boolean traffic=b.get("rxMbps") instanceof Number rx&&b.get("txMbps") instanceof Number tx&&rx.doubleValue()>=0&&tx.doubleValue()>=0&&rx.doubleValue()<1_000_000&&tx.doubleValue()<1_000_000;
  if(traffic)repo.insertTraffic(List.of(new TrafficSample(0,device.id(),((Number)b.get("rxMbps")).doubleValue(),((Number)b.get("txMbps")).doubleValue(),LocalDateTime.now().withNano(0))));
  return Map.of("success",true,"device",device.name(),"trafficSaved",traffic);
 }
 private static int percent(Object v){if(!(v instanceof Number n))throw new IllegalArgumentException("cpu and mem must be numbers");double d=n.doubleValue();if(d<0||d>100)throw new IllegalArgumentException("cpu and mem must be between 0 and 100");return(int)Math.round(d);}
 private static final class AccessDeniedException extends RuntimeException{private static final long serialVersionUID=1L;AccessDeniedException(String m){super(m);}}
 private static String safe(Exception e){return e.getMessage()==null?e.getClass().getSimpleName():e.getMessage();}
}
