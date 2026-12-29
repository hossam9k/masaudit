#import <FMDB/FMDB.h>

@implementation Legacy
- (FMResultSet *)orders:(NSString *)name page:(NSInteger)page {
    NSString *sql = [NSString stringWithFormat:@"SELECT * FROM %@ WHERE name = ? LIMIT %ld", kOrdersTable, (long)page];
    return [self.db executeQuery:sql, name];
}

- (FMResultSet *)bound:(NSString *)name {
    return [self.db executeQueryWithFormat:@"SELECT * FROM orders WHERE name = %@", name];
}
@end
