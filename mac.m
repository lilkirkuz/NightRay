#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <Security/Authorization.h>

int main(void) {
 @autoreleasepool {
  NSData *input = [[NSFileHandle fileHandleWithStandardInput] readDataToEndOfFile];
  NSDictionary *args = [NSJSONSerialization JSONObjectWithData:input options:0 error:nil];
  if (!args) return 1;
  NSString *sid = args[@"service"];
  if (!sid) {
    NSDictionary *global = CFBridgingRelease(SCDynamicStoreCopyValue(NULL, CFSTR("State:/Network/Global/IPv4")));
    sid = global[@"PrimaryService"];
  }
  if (!sid) return 2;
  AuthorizationRef auth = NULL;
  if (args[@"set"] && AuthorizationCreate(NULL,NULL,0,&auth)!=errAuthorizationSuccess) return 3;
  SCPreferencesRef prefs = auth ? SCPreferencesCreateWithAuthorization(NULL,CFSTR("NightRay"),NULL,auth) : SCPreferencesCreate(NULL,CFSTR("NightRay"),NULL);
  if (!prefs || (auth && !SCPreferencesLock(prefs,true))) return 4;
  SCNetworkServiceRef service = SCNetworkServiceCopy(prefs,(__bridge CFStringRef)sid);
  if (!service) return 5;
  SCNetworkProtocolRef proto = SCNetworkServiceCopyProtocol(service,kSCNetworkProtocolTypeProxies);
  if (!proto || !SCNetworkProtocolGetEnabled(proto)) return 6;
  NSMutableDictionary *cfg = [(__bridge NSDictionary *)SCNetworkProtocolGetConfiguration(proto) mutableCopy] ?: [NSMutableDictionary new];
  NSArray *keys = @[@"HTTPEnable",@"HTTPProxy",@"HTTPPort",@"HTTPSEnable",@"HTTPSProxy",@"HTTPSPort",@"ProxyAutoConfigEnable",@"ProxyAutoDiscoveryEnable",@"SOCKSEnable"];
  NSMutableDictionary *old = [NSMutableDictionary new];
  for (NSString *k in keys) if (cfg[k]) old[k]=cfg[k];
  if (auth) {
    if (![old isEqualToDictionary:args[@"expected"]]) return 7;
    for (NSString *k in keys) cfg[k]=args[@"set"][k];
    if (!SCNetworkProtocolSetConfiguration(proto,(__bridge CFDictionaryRef)cfg) || !SCPreferencesCommitChanges(prefs) || !SCPreferencesApplyChanges(prefs)) return 8;
    SCPreferencesUnlock(prefs);
  }
  NSData *outData=[NSJSONSerialization dataWithJSONObject:@{@"service":sid,@"values":old} options:0 error:nil];
  [[NSFileHandle fileHandleWithStandardOutput] writeData:outData];
  return 0;
 }
}
