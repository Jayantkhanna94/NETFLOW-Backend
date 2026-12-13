package com.netflow;

import java.nio.file.Path;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

public final class Main {
 private Main(){}
 public static void main(String[] args){Path props=Path.of(args.length>0?args[0]:"netflow.properties");try{Database db=Database.open(props);Repository repo=new Repository(db);Seeder.seedIfEmpty(repo);System.out.println("Database: "+db.describe());if(args.length>1&&args[1].equals("--cli")){new App(repo).run();}else new ApiServer(repo).start(Integer.parseInt(System.getenv().getOrDefault("NETFLOW_PORT","8080")));}catch(Exception e){System.err.println("Could not start NetFlow: "+e.getMessage());e.printStackTrace();System.exit(1);}}
}
