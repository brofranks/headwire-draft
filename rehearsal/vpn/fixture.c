#include <jni.h>
#include <stdatomic.h>
#include <android/log.h>
#include "headwire_android.h"

static JavaVM *vm;
static jobject svc;
static jmethodID protectSocket;
static int32_t h;
static _Atomic unsigned count;
static int failed(JNIEnv *e, char *err) {
    if (!err) return 0;
    (*e)->ThrowNew(e, (*e)->FindClass(e, "java/lang/IllegalStateException"), err);
    HeadwireFree(err);
    return 1;
}
static int32_t protect(void *ctx, int32_t fd) {
    JNIEnv *e;
    int own=(*vm)->GetEnv(vm,(void **)&e,JNI_VERSION_1_6)==JNI_EDETACHED;
    if (own && (*vm)->AttachCurrentThread(vm,&e,NULL)!=JNI_OK) return 0;
    jboolean ok=(*e)->CallBooleanMethod(e,svc,protectSocket,fd);
    if (own) (*vm)->DetachCurrentThread(vm);
    if (ok) atomic_fetch_add(&count,1);
    return ok;
}
JNIEXPORT jstring JNICALL Java_test_hwrc_Tunnel_prepareText(JNIEnv *e,jobject self,jstring text) {
    const char *s=(*e)->GetStringUTFChars(e,text,NULL);
    char *settings=NULL;
    char *err=HeadwirePrepareConfig(s,&h,&settings);
    (*e)->ReleaseStringUTFChars(e,text,s);
    if (failed(e,err)) return NULL;
    jstring result=(*e)->NewStringUTF(e,settings);
    HeadwireFree(settings);
    return result;
}
JNIEXPORT void JNICALL Java_test_hwrc_Tunnel_startEngine(JNIEnv *e,jobject self,jint fd,jstring name,jstring state) {
    (*e)->GetJavaVM(e,&vm);
    svc=(*e)->NewGlobalRef(e,self);
    protectSocket=(*e)->GetMethodID(e,(*e)->GetObjectClass(e,self),"protect","(I)Z");
    const char *n=(*e)->GetStringUTFChars(e,name,NULL),*a=(*e)->GetStringUTFChars(e,state,NULL);
    char *err=HeadwireNetworkChanged(h,n,a);
    (*e)->ReleaseStringUTFChars(e,name,n);
    (*e)->ReleaseStringUTFChars(e,state,a);
    if (!failed(e,err)) failed(e,HeadwireStart(h,fd,protect,NULL));
}
JNIEXPORT jstring JNICALL Java_test_hwrc_Tunnel_status(JNIEnv *e,jobject self) {
    char *out=NULL;
    if (failed(e,HeadwireStatus(h,"ip",&out))) return NULL;
    jstring result=(*e)->NewStringUTF(e,out);
    HeadwireFree(out);
    return result;
}
JNIEXPORT void JNICALL Java_test_hwrc_Tunnel_stopEngine(JNIEnv *e,jobject self) {
    HeadwireStop(h);
    if (svc) (*e)->DeleteGlobalRef(e,svc);
    svc=NULL;
    __android_log_print(ANDROID_LOG_INFO,"rcprobe","protected sockets %u",atomic_exchange(&count,0));
}
