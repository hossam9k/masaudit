package com.acme.app;

import java.io.File;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

class Unzip {
    void unzip(ZipInputStream in, File dir) throws Exception {
        ZipEntry entry = in.getNextEntry();
        String name = entry.getName();
        String label = entry.getName();
        String target = entry.getName();
        String title = entry.getName();
        File first = new File(dir, target);
        File second = new File(dir, entry.getName());
        File third = new File(dir, name);
        File fourth = new File(dir, label);
        File fifth = new File(dir, title);
    }
}
