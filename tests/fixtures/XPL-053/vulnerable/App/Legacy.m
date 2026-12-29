#import <sqlite3.h>
#import <FMDB/FMDB.h>

@implementation Legacy
- (void)find:(NSString *)name {
    NSString *sql = [NSString stringWithFormat:@"SELECT * FROM accounts WHERE name = '%@'", name];
    sqlite3_prepare_v2(db, [sql UTF8String], -1, &statement, NULL);
}

- (FMResultSet *)orders:(NSString *)name {
    return [self.db executeQuery:[NSString stringWithFormat:@"SELECT * FROM orders WHERE name = '%@'", name]];
}

- (void)remove:(NSString *)name {
    const char *sql = [[NSString stringWithFormat:@"DELETE FROM accounts WHERE name = '%@'", name] UTF8String];
    sqlite3_exec(db, sql, NULL, NULL, NULL);
}
@end
