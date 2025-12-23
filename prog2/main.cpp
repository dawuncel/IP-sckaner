#include <gtk/gtk.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/if_ether.h>
#include <sys/socket.h>
#include <unistd.h>
#include <map>
#include <vector>
#include <thread>
#include <mutex>

using namespace std;

struct Packet { string src, dst; int size; };
struct Susp { string reason; int count = 0; };

map<string,Susp> suspicious;
map<string,bool> blocked;
vector<Packet> packets;
mutex mtx;

bool capturing = false;
int sockfd = -1;

GtkWidget *listAll,*listSusp,*listBlock,*status;
GtkListStore *storeAll,*storeSusp,*storeBlock;


bool isLocal(const string& ip){
    return ip.starts_with("127.") || ip.starts_with("10.") ||
           ip.starts_with("192.168.") || ip=="0.0.0.0";
}

void iptables(const string& ip,bool block){
    if(isLocal(ip)) return;
    string cmd = "sudo iptables " +
        string(block?"-A":"-D") + " INPUT -s " + ip + " -j DROP";
    if(!system(cmd.c_str())) blocked[ip]=block;
}

bool detect(const string& ip,int size){
    if(isLocal(ip)) return false;
    auto &s = suspicious[ip];
    s.count++;
    if(size>1500) s.reason="Large packet";
    if(s.count>100) s.reason="Too many packets";
    return !s.reason.empty();
}


gboolean updateGUI(gpointer){
    lock_guard l(mtx);

    gtk_list_store_clear(storeAll);
    for(auto &p:packets){
        GtkTreeIter it;
        gtk_list_store_append(storeAll,&it);
        string s=p.src+" → "+p.dst+" ("+to_string(p.size)+")";
        gtk_list_store_set(storeAll,&it,0,s.c_str(),-1);
    }

    gtk_list_store_clear(storeSusp);
    for(auto &[ip,s]:suspicious){
        GtkTreeIter it;
        gtk_list_store_append(storeSusp,&it);
        gtk_list_store_set(storeSusp,&it,
            0,ip.c_str(),1,s.reason.c_str(),2,s.count,-1);
    }

    gtk_list_store_clear(storeBlock);
    for(auto &[ip,b]:blocked) if(b){
        GtkTreeIter it;
        gtk_list_store_append(storeBlock,&it);
        gtk_list_store_set(storeBlock,&it,0,ip.c_str(),-1);
    }

    string txt="Packets: "+to_string(packets.size())+
               " | Suspicious: "+to_string(suspicious.size())+
               " | Blocked: "+to_string(blocked.size());
    gtk_label_set_text(GTK_LABEL(status),txt.c_str());
    return TRUE;
}


void capture(){
    sockfd=socket(AF_PACKET,SOCK_RAW,htons(ETH_P_ALL));
    unsigned char buf[65536];

    while(capturing){
        ssize_t sz=recvfrom(sockfd,buf,sizeof(buf),0,nullptr,nullptr);
        if(sz<=0) continue;

        auto *eth=(ethhdr*)buf;
        if(ntohs(eth->h_proto)!=ETH_P_IP) continue;

        auto *ip=(iphdr*)(buf+sizeof(ethhdr));
        char s[INET_ADDRSTRLEN],d[INET_ADDRSTRLEN];
        inet_ntop(AF_INET,&ip->saddr,s,sizeof(s));
        inet_ntop(AF_INET,&ip->daddr,d,sizeof(d));

        {
            lock_guard l(mtx);
            packets.push_back({s,d,(int)sz});
            if(packets.size()>200) packets.erase(packets.begin());
        }
        if(detect(s,sz))
            printf("[!] %s %s (%d)\n",s,
                   suspicious[s].reason.c_str(),sz);
    }
    close(sockfd);
}


void toggle(GtkButton *b){
    capturing=!capturing;
    gtk_button_set_label(b,capturing?"Stop":"Start");
    if(capturing) thread(capture).detach();
}

void select(GtkTreeView *view,bool block){
    GtkTreeIter it; GtkTreeModel *m;
    auto sel=gtk_tree_view_get_selection(view);
    if(gtk_tree_selection_get_selected(sel,&m,&it)){
        gchar *ip; gtk_tree_model_get(m,&it,0,&ip,-1);
        iptables(ip,block); g_free(ip);
    }
}

void clearAll(){
    lock_guard l(mtx);
    packets.clear(); suspicious.clear();
}


void activate(GtkApplication *app){
    auto w=gtk_application_window_new(app);
    gtk_window_set_default_size(GTK_WINDOW(w),1000,500);

    auto v=gtk_box_new(GTK_ORIENTATION_VERTICAL,5);
    gtk_container_add(GTK_CONTAINER(w),v);

    auto h=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,5);
    gtk_box_pack_start(GTK_BOX(v),h,FALSE,FALSE,5);

    auto btn=gtk_button_new_with_label("Start");
    g_signal_connect(btn,"clicked",G_CALLBACK(toggle),NULL);
    gtk_box_pack_start(GTK_BOX(h),btn,1,1,0);

    auto mk=[&](const char*t,GtkWidget**l,GtkListStore**s,int cols){
        auto vb=gtk_box_new(GTK_ORIENTATION_VERTICAL,5);
        gtk_box_pack_start(GTK_BOX(v),vb,1,1,0);
        gtk_box_pack_start(GTK_BOX(vb),gtk_label_new(t),0,0,0);
        *s=gtk_list_store_new(cols,G_TYPE_STRING,G_TYPE_STRING,G_TYPE_INT);
        *l=gtk_tree_view_new_with_model(GTK_TREE_MODEL(*s));
        for(int i=0;i<cols;i++)
            gtk_tree_view_append_column(GTK_TREE_VIEW(*l),
                gtk_tree_view_column_new_with_attributes(
                "",gtk_cell_renderer_text_new(),"text",i,NULL));
        auto sc=gtk_scrolled_window_new(NULL,NULL);
        gtk_container_add(GTK_CONTAINER(sc),*l);
        gtk_box_pack_start(GTK_BOX(vb),sc,1,1,0);
    };

    mk("Packets",&listAll,&storeAll,1);
    mk("Suspicious",&listSusp,&storeSusp,3);
    mk("Blocked",&listBlock,&storeBlock,1);

    status=gtk_label_new("Ready");
    gtk_box_pack_start(GTK_BOX(v),status,0,0,0);

    g_timeout_add(500,updateGUI,NULL);
    gtk_widget_show_all(w);
}

int main(int c,char**v){
    auto app=gtk_application_new("net.monitor",G_APPLICATION_FLAGS_NONE);
    g_signal_connect(app,"activate",G_CALLBACK(activate),NULL);
    return g_application_run(G_APPLICATION(app),c,v);
}

