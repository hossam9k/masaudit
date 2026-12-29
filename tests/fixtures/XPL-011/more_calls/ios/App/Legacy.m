@implementation Legacy
- (void)encrypt:(NSData *)data {
    CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, [@"q8Zt5vLp2XwRk9Nd" UTF8String], kCCKeySizeAES128, iv,
            data.bytes, data.length, out, size, &moved);
}
@end
