package com.scarface.stegostudio;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;

/** RGB-LSB codec supporting legacy SCSTEG01 and encrypted SCSTEG02 packets. */
public final class StegoCodec {
    private StegoCodec() {}

    private static long availableHeap() {
        Runtime vm = Runtime.getRuntime();
        return vm.maxMemory() - (vm.totalMemory() - vm.freeMemory());
    }

    static byte[] readCarrier(InputStream in) throws Exception {
        // Leave space for buffer growth, the final array, and processing.
        long limit = Math.min(64L << 20, availableHeap() / 6);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] buffer = new byte[65536];
        int count;
        while ((count = in.read(buffer)) != -1) {
            if ((long) bytes.size() + count > limit) {
                throw new Exception("File too large for available memory (limit " + (limit >> 20) + " MiB).");
            }
            bytes.write(buffer, 0, count);
        }
        return bytes.toByteArray();
    }

    static void checkDimensions(int width, int height) throws Exception {
        long pixels = (long) width * height;
        if (width <= 0 || height <= 0 || pixels > 24_000_000L ||
                width > 32768 || height > 32768 || pixels > availableHeap() / 8) {
            throw new Exception("Image too large or invalid. Choose a smaller original image.");
        }
    }

    static Bitmap decodeCarrier(byte[] bytes) throws Exception {
        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inJustDecodeBounds = true;
        BitmapFactory.decodeByteArray(bytes, 0, bytes.length, options);
        checkDimensions(options.outWidth, options.outHeight);
        options.inJustDecodeBounds = false;
        options.inMutable = true;
        options.inPreferredConfig = Bitmap.Config.ARGB_8888;
        Bitmap bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.length, options);
        if (bmp == null) throw new Exception("Could not decode image.");
        return bmp;
    }

    public static Bitmap decodeBitmap(InputStream in) throws Exception {
        return decodeCarrier(readCarrier(in));
    }

    /** Raw number of packet bytes available through RGB LSBs. */
    public static int capacityBytes(Bitmap bmp) {
        long channels = (long) bmp.getWidth() * bmp.getHeight() * 3L;
        return (int) Math.min(Integer.MAX_VALUE, channels / 8L);
    }

    public static int maxMessageBytes(Bitmap bmp, boolean encrypted) {
        int overhead = encrypted
                ? StegoPacket.ENCRYPTED_HEADER_BYTES + StegoPacket.GCM_TAG_BYTES
                : StegoPacket.LEGACY_HEADER_BYTES;
        return Math.max(0, capacityBytes(bmp) - overhead);
    }

    public static int encode(Bitmap bmp, String message, char[] password, boolean encrypted, OutputStream output) throws Exception {
        if (message.isEmpty()) throw new Exception("Enter a message before encoding.");
        byte[] packet = encrypted
                ? StegoPacket.buildEncrypted(message, password)
                : StegoPacket.buildLegacy(message);

        long requiredBits = (long) packet.length * 8L;
        long availableBits = (long) bmp.getWidth() * bmp.getHeight() * 3L;
        if (requiredBits > availableBits) {
            throw new Exception("Message packet needs " + packet.length + " bytes, but this image can store " + (availableBits / 8L) + " bytes.");
        }

        int w = bmp.getWidth(), h = bmp.getHeight();
        int[] pixels = new int[w];
        int bitIndex = 0;
        int required = packet.length * 8;
        for (int y = 0; y < h && bitIndex < required; y++) {
            bmp.getPixels(pixels, 0, w, 0, y, w, 1);
            for (int i = 0; i < pixels.length && bitIndex < required; i++) {
                int c = pixels[i];
                int a = Color.alpha(c), r = Color.red(c), g = Color.green(c), b = Color.blue(c);
                if (bitIndex < required) r = (r & 0xFE) | bit(packet, bitIndex++);
                if (bitIndex < required) g = (g & 0xFE) | bit(packet, bitIndex++);
                if (bitIndex < required) b = (b & 0xFE) | bit(packet, bitIndex++);
                pixels[i] = Color.argb(a, r, g, b);
            }
            bmp.setPixels(pixels, 0, w, 0, y, w, 1);
        }
        if (!bmp.compress(Bitmap.CompressFormat.PNG, 100, output)) throw new Exception("Could not save PNG.");
        output.flush();
        return packet.length;
    }

    /** Legacy convenience overload: SCSTEG01. */
    public static int encode(Bitmap bmp, String message, OutputStream output) throws Exception {
        return encode(bmp, message, new char[0], false, output);
    }

    private static int bit(byte[] data, int bitIndex) {
        int value = data[bitIndex / 8] & 0xFF;
        return (value >> (7 - (bitIndex % 8))) & 1;
    }

    public static StegoPacket.Decoded decode(Bitmap bmp, char[] password) throws Exception {
        int capacity = capacityBytes(bmp);
        if (capacity < StegoPacket.MAGIC_BYTES) throw new Exception("Image is too small to contain a Studio message.");

        byte[] magic = readLsbBytes(bmp, StegoPacket.MAGIC_BYTES);
        int headerBytes = StegoPacket.headerBytesForMagic(magic);
        if (capacity < headerBytes) throw new Exception("Image is too small to contain the Studio packet header.");

        byte[] header = readLsbBytes(bmp, headerBytes);
        StegoPacket.Header h = StegoPacket.parseHeader(header);
        if ((long) h.headerBytes + h.payloadLength > capacity) {
            throw new Exception("The hidden header is damaged or reports an impossible size.");
        }

        byte[] packet = readLsbBytes(bmp, h.headerBytes + h.payloadLength);
        return StegoPacket.decodePacket(packet, password);
    }

    /** Legacy convenience overload. */
    public static StegoPacket.Decoded decode(Bitmap bmp) throws Exception {
        return decode(bmp, new char[0]);
    }

    private static byte[] readLsbBytes(Bitmap bmp, int byteCount) {
        byte[] out = new byte[byteCount];
        int w = bmp.getWidth(), h = bmp.getHeight();
        int[] pixels = new int[w];
        int bitIndex = 0, totalBits = byteCount * 8;
        for (int y = 0; y < h && bitIndex < totalBits; y++) {
            bmp.getPixels(pixels, 0, w, 0, y, w, 1);
            for (int pixel : pixels) {
                for (int shift = 16; shift >= 0; shift -= 8) {
                    if (bitIndex == totalBits) return out;
                    int channelBit = (pixel >>> shift) & 1;
                    out[bitIndex / 8] |= (byte) (channelBit << (7 - bitIndex % 8));
                    bitIndex++;
                }
            }
        }
        return out;
    }
}
