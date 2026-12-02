#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

/// Objective-C runtime bridge at 0x004000..0x0045e0 [M]
@interface SKYSDKRuntimeInvoker : NSObject

+ (void)invokeWebManagerConfigureWithAppId:(NSString *)appId
                                    siteId:(NSString *)siteId
                             launchOptions:(nullable NSDictionary<UIApplicationLaunchOptionsKey, id> *)launchOptions;

+ (BOOL)invokeWebManagerHandleAttributionWithURL:(NSURL *)url;

+ (void)invokeWebManagerOpenUrl;

@end

FOUNDATION_EXPORT void BDSDKSkySDKConfigure(
    NSString *appId,
    NSString *siteId,
    NSDictionary<UIApplicationLaunchOptionsKey, id> * _Nullable launchOptions
);

FOUNDATION_EXPORT BOOL BDSDKSkySDKHandleAttribution(NSURL *url);

NS_ASSUME_NONNULL_END
