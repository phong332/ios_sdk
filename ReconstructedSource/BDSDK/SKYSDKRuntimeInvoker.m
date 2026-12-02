#import "SKYSDKRuntimeInvoker.h"
#import <objc/message.h>

// Force-load anchor exported by SKYSDK at 0x07327c [M]
extern void SKYSDKWebManagerForceLoad(void);

// C entry points at 0x004000 and 0x004018 [M]
void BDSDKSkySDKConfigure(
    NSString *appId,
    NSString *siteId,
    NSDictionary<UIApplicationLaunchOptionsKey, id> * _Nullable launchOptions
) {
    [SKYSDKRuntimeInvoker invokeWebManagerConfigureWithAppId:appId
                                                      siteId:siteId
                                               launchOptions:launchOptions];
}

BOOL BDSDKSkySDKHandleAttribution(NSURL *url) {
    return [SKYSDKRuntimeInvoker invokeWebManagerHandleAttributionWithURL:url];
}

@implementation SKYSDKRuntimeInvoker

/// Resolve SKYSDKWebManager singleton dynamically from candidate class/selector names (0x07a820..0x07a86b [M])
+ (nullable id)resolveSharedWebManager {
    SKYSDKWebManagerForceLoad();
    NSArray<NSString *> *classNames = @[
        @"SKYSDKWebManager",
        @"SKYSDK.SKYSDKWebManager",
        @"SKYSDKKit.SKYSDKWebManager"
    ];
    NSArray<NSString *> *selectorNames = @[
        @"shared",
        @"sharedInstance"
    ];
    for (NSString *className in classNames) {
        Class cls = NSClassFromString(className);
        if (!cls) {
            continue;
        }
        for (NSString *selName in selectorNames) {
            SEL sel = NSSelectorFromString(selName);
            if ([cls respondsToSelector:sel]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
                id instance = [cls performSelector:sel];
#pragma clang diagnostic pop
                if (instance) {
                    return instance;
                }
            }
        }
    }
    return nil;
}

/// 0x004028..0x004290 [M]
+ (void)invokeWebManagerConfigureWithAppId:(NSString *)appId
                                    siteId:(NSString *)siteId
                             launchOptions:(nullable NSDictionary<UIApplicationLaunchOptionsKey, id> *)launchOptions {
    id manager = [self resolveSharedWebManager];
    if (!manager) {
        return;
    }
    NSArray<NSString *> *configureSelectors = @[
        @"configureWithAppId:siteId:launchOptions:",
        @"configure:siteId:launchOptions:"
    ];
    for (NSString *selName in configureSelectors) {
        SEL sel = NSSelectorFromString(selName);
        if ([manager respondsToSelector:sel]) {
            void (*msgSend)(id, SEL, NSString *, NSString *, NSDictionary *) = (void (*)(id, SEL, NSString *, NSString *, NSDictionary *))objc_msgSend;
            msgSend(manager, sel, appId, siteId, launchOptions);
            return;
        }
    }
}

/// 0x004290..0x004440 [M]
+ (BOOL)invokeWebManagerHandleAttributionWithURL:(NSURL *)url {
    id manager = [self resolveSharedWebManager];
    if (!manager) {
        return NO;
    }
    SEL sel = NSSelectorFromString(@"handleAttributionWithUrl:");
    if ([manager respondsToSelector:sel]) {
        BOOL (*msgSend)(id, SEL, NSURL *) = (BOOL (*)(id, SEL, NSURL *))objc_msgSend;
        return msgSend(manager, sel, url);
    }
    return NO;
}

/// 0x004440..0x0045e0 [M]
+ (void)invokeWebManagerOpenUrl {
    id manager = [self resolveSharedWebManager];
    if (!manager) {
        return;
    }
    SEL sel = NSSelectorFromString(@"openUrl");
    if ([manager respondsToSelector:sel]) {
        void (*msgSend)(id, SEL) = (void (*)(id, SEL))objc_msgSend;
        msgSend(manager, sel);
    }
}

@end
