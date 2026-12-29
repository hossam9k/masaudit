package com.example.bank;

public class ReceiptProvider extends ContentProvider {
    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        String name = uri.getLastPathSegment();
        if (name == null || name.contains("..")) {
            throw new FileNotFoundException();
        }
        return ParcelFileDescriptor.open(new File(getContext().getFilesDir(), name), MODE_READ_ONLY);
    }
}
