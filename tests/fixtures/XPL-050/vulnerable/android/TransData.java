package com.example.till;

@DatabaseTable(tableName = "trans_data")
public class TransData {
    @DatabaseField
    private String pan;
    @DatabaseField(columnName = "t1")
    private String track1;
    private String track3; // not a column

    public String getTrack2() {
        String track2 = decode(this.raw);
        return track2;
    }
}
