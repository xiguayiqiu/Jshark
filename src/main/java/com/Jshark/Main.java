package com.Jshark;

import com.Jshark.JFrame.JFshark;

import javax.swing.*;
import java.util.logging.Logger;

public class Main {
    private static final Logger logger = Logger.getLogger(Main.class.getName());
    
    // 静态代码块预加载Weka库，确保依赖正确
    static {
        try {
            // 尝试加载Weka的关键类来验证依赖是否正确
            Class.forName("weka.classifiers.Classifier");
            logger.info("Weka库加载成功");
        } catch (ClassNotFoundException e) {
            logger.severe("Weka库加载失败，classifiers.Classifier类未找到: " + e.getMessage());
            // 这里不抛出异常，而是在实际使用时再处理，但提前记录日志
        }
        
        try {
            // 尝试加载Drools库
            Class.forName("org.kie.api.KieServices");
            logger.info("Drools库加载成功");
        } catch (ClassNotFoundException e) {
            logger.severe("Drools库加载失败，KieServices类未找到: " + e.getMessage());
            // 同样提前记录日志
        }
    }
    
    public static void main(String[] args) {
        // 设置FlatLaf主题
        try {
            UIManager.setLookAndFeel("com.formdev.flatlaf.FlatLightLaf");
        } catch (Exception ex) {
            System.err.println("Failed to initialize FlatLaf");
        }
        
        // 设置未捕获异常处理器
        Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> {
            showErrorDialog("未处理的异常: " + throwable.getMessage());
            throwable.printStackTrace();
        });

        SwingUtilities.invokeLater(() -> {
            try {
                JFshark jFshark = new JFshark();
                jFshark.setVisible(true);
            } catch (Exception e) {
                showErrorDialog("启动界面失败: " + e.getMessage());
                e.printStackTrace();
                System.exit(1);
            }
        });
    }

    private static void showErrorDialog(String message) {
        try {
            JOptionPane.showMessageDialog(null,
                    message,
                    "应用启动错误",
                    JOptionPane.ERROR_MESSAGE);
        } catch (Exception e) {
            // 如果Swing也初始化失败，至少打印到stderr
            System.err.println(message);
        }
    }
}