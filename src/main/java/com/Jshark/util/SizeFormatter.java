package com.Jshark.util;

/**
 * 包大小格式化工具类
 * 用于自动换算和添加单位
 */
public class SizeFormatter {
    
    /**
     * 格式化包大小，自动选择合适的单位
     * @param size 包大小（字节）
     * @return 格式化后的字符串，包含单位
     */
    public static String formatPacketSize(double size) {
        if (size <= 0) {
            return "0 字节";
        }
        
        if (size < 1024) {
            return String.format("%.2f 字节", size);
        } else if (size < 1024 * 1024) {
            return String.format("%.2f KB", size / 1024);
        } else if (size < 1024 * 1024 * 1024) {
            return String.format("%.2f MB", size / (1024 * 1024));
        } else {
            return String.format("%.2f GB", size / (1024 * 1024 * 1024));
        }
    }
    
    /**
     * 格式化字节数，自动选择合适的单位
     * @param bytes 字节数
     * @return 格式化后的字符串，包含单位
     */
    public static String formatBytes(long bytes) {
        if (bytes <= 0) {
            return "0 字节";
        }
        
        if (bytes < 1024) {
            return bytes + " 字节";
        } else if (bytes < 1024 * 1024) {
            return String.format("%.2f KB", bytes / 1024.0);
        } else if (bytes < 1024 * 1024 * 1024) {
            return String.format("%.2f MB", bytes / (1024.0 * 1024));
        } else {
            return String.format("%.2f GB", bytes / (1024.0 * 1024 * 1024));
        }
    }
    
    /**
     * 格式化数据速率，自动选择合适的单位
     * @param bytesPerSecond 字节/秒
     * @return 格式化后的字符串，包含单位
     */
    public static String formatDataRate(double bytesPerSecond) {
        if (bytesPerSecond <= 0) {
            return "0 字节/秒";
        }
        
        if (bytesPerSecond < 1024) {
            return String.format("%.2f 字节/秒", bytesPerSecond);
        } else if (bytesPerSecond < 1024 * 1024) {
            return String.format("%.2f KB/秒", bytesPerSecond / 1024);
        } else if (bytesPerSecond < 1024 * 1024 * 1024) {
            return String.format("%.2f MB/秒", bytesPerSecond / (1024 * 1024));
        } else {
            return String.format("%.2f GB/秒", bytesPerSecond / (1024 * 1024 * 1024));
        }
    }
}