#import <AFNetworking/AFNetworking.h>

@implementation Client
- (void)setUp {
    self.manager = [AFHTTPSessionManager manager];
    self.manager.securityPolicy.allowInvalidCertificates = YES;
    self.manager.securityPolicy.validatesDomainName = NO;
}
- (void)openStream {
    NSDictionary *settings = @{(NSString *)kCFStreamSSLValidatesCertificateChain: @NO};
    CFReadStreamSetProperty(self.stream, kCFStreamPropertySSLSettings, (__bridge CFTypeRef)settings);
}
@end
