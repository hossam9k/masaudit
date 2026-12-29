#import <AFNetworking/AFNetworking.h>

@implementation Pinned
- (void)setUp {
    AFSecurityPolicy *policy = [AFSecurityPolicy policyWithPinningMode:AFSSLPinningModeCertificate];
    policy.allowInvalidCertificates = YES;   // our own certificate, compared with the bundled copy
    self.manager.securityPolicy = policy;
}
- (void)strict {
    self.manager.securityPolicy.allowInvalidCertificates = NO;
    self.manager.securityPolicy.validatesDomainName = YES;
}
@end
