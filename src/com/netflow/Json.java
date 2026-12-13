package com.netflow;

import java.lang.reflect.*;
import java.time.temporal.TemporalAccessor;
import java.util.*;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

/** Small JSON codec for the built-in Java HTTP server; no non-Java runtime is required. */
final class Json {
 private Json(){}
 static Object parse(String s){ return new Parser(s).value(); }
 static String stringify(Object o){ StringBuilder b=new StringBuilder(); write(o,b); return b.toString(); }
 private static void write(Object o,StringBuilder b){
  if(o==null){b.append("null");return;} if(o instanceof String || o instanceof Character || o instanceof Enum<?> || o instanceof TemporalAccessor){ quote(o.toString(),b);return; }
  if(o instanceof Number || o instanceof Boolean){b.append(o);return;}
  if(o instanceof Optional<?> x){write(x.orElse(null),b);return;}
  if(o instanceof Map<?,?> m){b.append('{');boolean first=true;for(var e:m.entrySet()){if(!first)b.append(',');first=false;quote(String.valueOf(e.getKey()),b);b.append(':');write(e.getValue(),b);}b.append('}');return;}
  if(o instanceof Iterable<?> it){b.append('[');boolean f=true;for(Object x:it){if(!f)b.append(',');f=false;write(x,b);}b.append(']');return;}
  if(o.getClass().isArray()){b.append('[');for(int i=0;i<Array.getLength(o);i++){if(i>0)b.append(',');write(Array.get(o,i),b);}b.append(']');return;}
  if(o.getClass().isRecord()){b.append('{');boolean f=true;for(RecordComponent c:o.getClass().getRecordComponents()){try{if(!f)b.append(',');f=false;quote(c.getName(),b);b.append(':');write(c.getAccessor().invoke(o),b);}catch(Exception ignored){}}b.append('}');return;}
  quote(o.toString(),b);
 }
 private static void quote(String s,StringBuilder b){b.append('"');for(char c:s.toCharArray()){switch(c){case '"'->b.append("\\\"");case '\\'->b.append("\\\\");case '\n'->b.append("\\n");case '\r'->b.append("\\r");case '\t'->b.append("\\t");default->{if(c<32)b.append(String.format("\\u%04x",(int)c));else b.append(c);}}}b.append('"');}
 private static final class Parser{final String s;int i;Parser(String s){this.s=s==null?"":s;}void ws(){while(i<s.length()&&Character.isWhitespace(s.charAt(i)))i++;}Object value(){ws();if(i>=s.length())return Map.of();char c=s.charAt(i);if(c=='{')return obj();if(c=='[')return arr();if(c=='"')return str();if(s.startsWith("true",i)){i+=4;return true;}if(s.startsWith("false",i)){i+=5;return false;}if(s.startsWith("null",i)){i+=4;return null;}int a=i;while(i<s.length()&&"-+0123456789.eE".indexOf(s.charAt(i))>=0)i++;String n=s.substring(a,i);try{return n.contains(".")||n.contains("e")||n.contains("E")?Double.valueOf(n):Long.valueOf(n);}catch(Exception e){return "";}}Map<String,Object> obj(){Map<String,Object>m=new LinkedHashMap<>();i++;ws();while(i<s.length()&&s.charAt(i)!='}'){String k=str();ws();if(i<s.length())i++;Object v=value();m.put(k,v);ws();if(i<s.length()&&s.charAt(i)==','){i++;ws();}else break;}if(i<s.length())i++;return m;}List<Object>arr(){List<Object>a=new ArrayList<>();i++;ws();while(i<s.length()&&s.charAt(i)!=']'){a.add(value());ws();if(i<s.length()&&s.charAt(i)==','){i++;ws();}else break;}if(i<s.length())i++;return a;}String str(){ws();if(i<s.length()&&s.charAt(i)=='"')i++;StringBuilder b=new StringBuilder();while(i<s.length()){char c=s.charAt(i++);if(c=='"')break;if(c=='\\'&&i<s.length()){char n=s.charAt(i++);b.append(switch(n){case 'n'->'\n';case 'r'->'\r';case 't'->'\t';default->n;});}else b.append(c);}return b.toString();}}
}
