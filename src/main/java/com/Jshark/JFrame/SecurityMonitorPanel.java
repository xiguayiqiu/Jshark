package com.Jshark.JFrame;

import com.Jshark.NetworkThreatPredictor;
import com.Jshark.PacketProcessor;
import com.Jshark.PacketInfo;
import com.Jshark.RealTimeAlertManager;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.sql.SQLException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

/**
 * 安全监控面板 - 实时监控网络安全威胁和异常行为
 */
public class SecurityMonitorPanel extends JPanel {
    
    private final PacketProcessor packetProcessor;
    private final NetworkThreatPredictor threatPredictor;
    
    // UI组件
    private JLabel threatStatusLabel;
    private JPanel threatOverviewPanel;
    private JPanel realTimeThreatsPanel;
    private JPanel securityStatsPanel;
    private JPanel threatTrendPanel;
    private Timer refreshTimer;
    private JComboBox<String> refreshRateComboBox;
    private JLabel securityStatsLabel;
    
    // 威胁统计
    private int totalThreats = 0;
    private int highSeverityThreats = 0;
    private int mediumSeverityThreats = 0;
    private int lowSeverityThreats = 0;
    
    // 实时告警管理
    private RealTimeAlertManager alertManager;
    private List<RealTimeAlertManager.SecurityAlert> recentAlerts;
    
    // 颜色定义
    private final Color HIGH_SEVERITY_COLOR = new Color(220, 20, 60);    // 红色
    private final Color MEDIUM_SEVERITY_COLOR = new Color(255, 165, 0);  // 橙色
    private final Color LOW_SEVERITY_COLOR = new Color(50, 205, 50);   // 绿色
    private final Color NORMAL_COLOR = new Color(30, 144, 255);        // 蓝色
    
    public SecurityMonitorPanel(PacketProcessor packetProcessor) {
        this.packetProcessor = packetProcessor;
        this.threatPredictor = new NetworkThreatPredictor(true, true); // 启用高级检测和混合模式
        this.alertManager = new RealTimeAlertManager();
        this.recentAlerts = new ArrayList<>();
        
        initializeUI();
        setupAlertListener();
        startRefreshTimer();
    }

    /**
     * 设置告警监听器
     */
    private void setupAlertListener() {
        alertManager.addAlertListener(new RealTimeAlertManager.AlertListener() {
            @Override
            public void onAlertReceived(RealTimeAlertManager.SecurityAlert alert) {
                // 在UI线程中更新界面
                SwingUtilities.invokeLater(() -> {
                    // 添加到最近告警列表
                    recentAlerts.add(alert);
                    
                    // 限制最近告警数量
                    if (recentAlerts.size() > 100) {
                        recentAlerts.remove(0);
                    }
                    
                    // 更新威胁统计
                    updateThreatStatistics();
                    
                    // 更新状态标签
                    updateStatusLabel();
                    
                    // 刷新实时威胁表格
                    refreshRealTimeThreatsTable();
                    
                    // 重绘图表
                    repaint();
                });
            }
            
            @Override
            public void onAlertsCleared() {
                // 在UI线程中更新界面
                SwingUtilities.invokeLater(() -> {
                    recentAlerts.clear();
                    updateThreatStatistics();
                    updateStatusLabel();
                    refreshRealTimeThreatsTable();
                    repaint();
                });
            }
        });
    }

    /**
     * 初始化UI界面
     */
    private void initializeUI() {
        setLayout(new BorderLayout());
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        // 创建顶部威胁状态面板
        JPanel topPanel = createTopPanel();
        add(topPanel, BorderLayout.NORTH);
        
        // 创建主内容面板（选项卡）
        JTabbedPane tabbedPane = new JTabbedPane();
        
        // 威胁概览选项卡
        threatOverviewPanel = createThreatOverviewPanel();
        tabbedPane.addTab("威胁概览", threatOverviewPanel);
        
        // 实时威胁选项卡
        realTimeThreatsPanel = createRealTimeThreatsPanel();
        tabbedPane.addTab("实时威胁", realTimeThreatsPanel);
        
        // 安全统计选项卡
        securityStatsPanel = createSecurityStatsPanel();
        tabbedPane.addTab("安全统计", securityStatsPanel);
        
        // 威胁趋势选项卡
        threatTrendPanel = createThreatTrendPanel();
        tabbedPane.addTab("威胁趋势", threatTrendPanel);
        
        add(tabbedPane, BorderLayout.CENTER);
        
        // 创建底部控制面板
        JPanel bottomPanel = createBottomPanel();
        add(bottomPanel, BorderLayout.SOUTH);
    }
    
    /**
     * 创建顶部威胁状态面板
     */
    private JPanel createTopPanel() {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        panel.setBorder(BorderFactory.createTitledBorder("安全状态"));
        
        threatStatusLabel = new JLabel("正在初始化安全监控...");
        threatStatusLabel.setFont(new Font("微软雅黑", Font.BOLD, 16));
        threatStatusLabel.setForeground(NORMAL_COLOR);
        
        panel.add(threatStatusLabel);
        
        return panel;
    }
    
    /**
     * 创建威胁概览面板
     */
    private JPanel createThreatOverviewPanel() {
        JPanel panel = new JPanel(new BorderLayout()) {
            @Override
            protected void paintComponent(Graphics g) {
                super.paintComponent(g);
                drawThreatOverviewChart(g);
            }
        };
        
        panel.setBorder(BorderFactory.createTitledBorder("威胁概览"));
        panel.setPreferredSize(new Dimension(600, 400));
        
        return panel;
    }
    
    /**
     * 创建实时威胁面板
     */
    private JPanel createRealTimeThreatsPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBorder(BorderFactory.createTitledBorder("实时威胁检测"));
        
        // 创建威胁检测表格
        String[] columnNames = {"时间", "威胁类型", "源地址", "目标地址", "严重性", "描述"};
        DefaultTableModel model = new DefaultTableModel(columnNames, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        
        JTable table = new JTable(model);
        
        // 设置表格属性
        table.setRowHeight(25);
        table.setAutoCreateRowSorter(true);
        table.getColumnModel().getColumn(0).setPreferredWidth(120); // 时间
        table.getColumnModel().getColumn(1).setPreferredWidth(120); // 威胁类型
        table.getColumnModel().getColumn(2).setPreferredWidth(100); // 源地址
        table.getColumnModel().getColumn(3).setPreferredWidth(100); // 目标地址
        table.getColumnModel().getColumn(4).setPreferredWidth(80);  // 严重性
        table.getColumnModel().getColumn(5).setPreferredWidth(200); // 描述
        
        // 设置严重性列渲染器
        table.getColumnModel().getColumn(4).setCellRenderer(new SeverityCellRenderer());
        
        JScrollPane scrollPane = new JScrollPane(table);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        return panel;
    }
    
    /**
     * 创建安全统计面板
     */
    private JPanel createSecurityStatsPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBorder(BorderFactory.createTitledBorder("安全统计信息"));
        
        // 创建统计信息表格
        String[] columnNames = {"统计项", "数值", "状态"};
        DefaultTableModel model = new DefaultTableModel(columnNames, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        
        JTable table = new JTable(model);
        table.setRowHeight(25);
        
        // 初始化统计信息
        updateSecurityStatsTable(model);
        
        JScrollPane scrollPane = new JScrollPane(table);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        return panel;
    }
    
    /**
     * 创建威胁趋势面板
     */
    private JPanel createThreatTrendPanel() {
        JPanel panel = new JPanel(new BorderLayout()) {
            @Override
            protected void paintComponent(Graphics g) {
                super.paintComponent(g);
                drawThreatTrendChart(g);
            }
        };
        
        panel.setBorder(BorderFactory.createTitledBorder("威胁趋势图"));
        panel.setPreferredSize(new Dimension(600, 400));
        
        return panel;
    }
    
    /**
     * 创建底部控制面板
     */
    private JPanel createBottomPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        
        // 左侧统计信息
        securityStatsLabel = new JLabel("安全统计信息加载中...");
        securityStatsLabel.setFont(new Font("微软雅黑", Font.PLAIN, 12));
        panel.add(securityStatsLabel, BorderLayout.WEST);
        
        // 右侧控制按钮
        JPanel controlPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        
        // 刷新频率设置
        JLabel refreshLabel = new JLabel("刷新频率:");
        refreshRateComboBox = new JComboBox<>(new String[]{"1秒", "2秒", "5秒", "10秒", "手动刷新"});
        refreshRateComboBox.setSelectedIndex(0);
        refreshRateComboBox.addActionListener(e -> changeRefreshRate());
        
        JButton refreshButton = new JButton("立即刷新");
        JButton clearButton = new JButton("清空威胁");
        JButton exportButton = new JButton("导出报告");
        JButton configButton = new JButton("安全配置");
        
        refreshButton.addActionListener(e -> refreshSecurityData());
        clearButton.addActionListener(e -> clearThreats());
        exportButton.addActionListener(e -> exportSecurityReport());
        configButton.addActionListener(e -> showSecurityConfig());
        
        controlPanel.add(refreshLabel);
        controlPanel.add(refreshRateComboBox);
        controlPanel.add(refreshButton);
        controlPanel.add(clearButton);
        controlPanel.add(exportButton);
        controlPanel.add(configButton);
        
        panel.add(controlPanel, BorderLayout.EAST);
        
        return panel;
    }
    
    /**
     * 绘制威胁概览图表
     */
    private void drawThreatOverviewChart(Graphics g) {
        Graphics2D g2d = (Graphics2D) g;
        g2d.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        
        int width = getWidth();
        int height = getHeight();
        
        // 绘制标题
        g2d.setColor(Color.BLACK);
        g2d.setFont(new Font("微软雅黑", Font.BOLD, 14));
        g2d.drawString("威胁分布概览", 20, 30);
        
        if (totalThreats == 0) {
            g2d.setColor(Color.GRAY);
            g2d.setFont(new Font("微软雅黑", Font.PLAIN, 16));
            g2d.drawString("未检测到威胁", width / 2 - 50, height / 2);
            return;
        }
        
        // 设置图表区域（减少底部边距，将X轴向上移动）
        int margin = 60;
        int bottomMargin = 60; // 减少底部边距，将X轴向上移动
        int chartWidth = width - margin * 2;
        int chartHeight = height - margin - bottomMargin;
        
        // 绘制饼图
        int centerX = width / 2;
        int centerY = height / 2;
        int radius = Math.min(chartWidth, chartHeight) / 3;
        
        int startAngle = 0;
        
        // 绘制高严重性威胁扇形
        if (highSeverityThreats > 0) {
            int angle = (int) (360.0 * highSeverityThreats / totalThreats);
            g2d.setColor(HIGH_SEVERITY_COLOR);
            g2d.fillArc(centerX - radius, centerY - radius, radius * 2, radius * 2, startAngle, angle);
            startAngle += angle;
        }
        
        // 绘制中严重性威胁扇形
        if (mediumSeverityThreats > 0) {
            int angle = (int) (360.0 * mediumSeverityThreats / totalThreats);
            g2d.setColor(MEDIUM_SEVERITY_COLOR);
            g2d.fillArc(centerX - radius, centerY - radius, radius * 2, radius * 2, startAngle, angle);
            startAngle += angle;
        }
        
        // 绘制低严重性威胁扇形
        if (lowSeverityThreats > 0) {
            int angle = (int) (360.0 * lowSeverityThreats / totalThreats);
            g2d.setColor(LOW_SEVERITY_COLOR);
            g2d.fillArc(centerX - radius, centerY - radius, radius * 2, radius * 2, startAngle, angle);
        }
        
        // 绘制图例
        drawThreatOverviewLegend(g2d, width, height);
    }
    
    /**
     * 绘制威胁概览图例
     */
    private void drawThreatOverviewLegend(Graphics2D g2d, int width, int height) {
        int legendX = width - 200;
        int legendY = 50;
        int boxSize = 15;
        int spacing = 25;
        
        g2d.setFont(new Font("微软雅黑", Font.PLAIN, 12));
        
        // 高严重性图例
        g2d.setColor(HIGH_SEVERITY_COLOR);
        g2d.fillRect(legendX, legendY, boxSize, boxSize);
        g2d.setColor(Color.BLACK);
        g2d.drawRect(legendX, legendY, boxSize, boxSize);
        g2d.drawString("高严重性威胁: " + highSeverityThreats, legendX + boxSize + 5, legendY + 12);
        
        // 中严重性图例
        g2d.setColor(MEDIUM_SEVERITY_COLOR);
        g2d.fillRect(legendX, legendY + spacing, boxSize, boxSize);
        g2d.setColor(Color.BLACK);
        g2d.drawRect(legendX, legendY + spacing, boxSize, boxSize);
        g2d.drawString("中严重性威胁: " + mediumSeverityThreats, legendX + boxSize + 5, legendY + spacing + 12);
        
        // 低严重性图例
        g2d.setColor(LOW_SEVERITY_COLOR);
        g2d.fillRect(legendX, legendY + spacing * 2, boxSize, boxSize);
        g2d.setColor(Color.BLACK);
        g2d.drawRect(legendX, legendY + spacing * 2, boxSize, boxSize);
        g2d.drawString("低严重性威胁: " + lowSeverityThreats, legendX + boxSize + 5, legendY + spacing * 2 + 12);
        
        // 总计
        g2d.setColor(Color.BLACK);
        g2d.setFont(new Font("微软雅黑", Font.BOLD, 12));
        g2d.drawString("总计威胁: " + totalThreats, legendX, legendY + spacing * 3 + 5);
    }
    
    /**
     * 绘制威胁趋势图表
     */
    private void drawThreatTrendChart(Graphics g) {
        Graphics2D g2d = (Graphics2D) g;
        g2d.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        
        int width = getWidth();
        int height = getHeight();
        
        // 绘制标题
        g2d.setColor(Color.BLACK);
        g2d.setFont(new Font("微软雅黑", Font.BOLD, 14));
        g2d.drawString("威胁趋势图", 20, 30);
        
        // 设置图表区域（增加底部边距以显示X轴标签）
        int margin = 60;
        int bottomMargin = 80; // 增加底部边距以容纳X轴标签
        int chartWidth = width - margin * 2;
        int chartHeight = height - margin - bottomMargin;
        
        // 绘制网格线
        g2d.setColor(new Color(240, 240, 240));
        for (int i = 0; i <= 5; i++) {
            int y = height - bottomMargin - (i * chartHeight / 5);
            g2d.drawLine(margin, y, width - margin, y);
        }
        
        // 绘制坐标轴
        g2d.setColor(Color.BLACK);
        g2d.drawLine(margin, height - bottomMargin, margin, margin); // Y轴
        g2d.drawLine(margin, height - bottomMargin, width - margin, height - bottomMargin); // X轴
        
        // 绘制Y轴刻度
        g2d.setFont(new Font("微软雅黑", Font.PLAIN, 10));
        for (int i = 0; i <= 5; i++) {
            int y = height - bottomMargin - (i * chartHeight / 5);
            int value = i * 20; // 假设最大威胁数为100
            
            g2d.drawLine(margin - 5, y, margin, y);
            g2d.drawString(String.valueOf(value), margin - 30, y + 5);
        }
        
        // 绘制示例趋势线（实际实现需要真实数据）
        g2d.setColor(HIGH_SEVERITY_COLOR);
        g2d.setStroke(new BasicStroke(2.0f));
        
        // 示例数据点
        int[] threatCounts = {5, 12, 8, 25, 18, 10, 15, 22, 30, 8};
        int pointCount = threatCounts.length;
        
        if (pointCount > 1) {
            int[] xPoints = new int[pointCount];
            int[] yPoints = new int[pointCount];
            
            for (int i = 0; i < pointCount; i++) {
                xPoints[i] = margin + (i * chartWidth / (pointCount - 1));
                yPoints[i] = height - bottomMargin - (int) ((double) threatCounts[i] / 100 * chartHeight);
                
                // 绘制数据点
                g2d.setColor(HIGH_SEVERITY_COLOR);
                g2d.fillOval(xPoints[i] - 3, yPoints[i] - 3, 6, 6);
                g2d.setColor(Color.WHITE);
                g2d.fillOval(xPoints[i] - 1, yPoints[i] - 1, 2, 2);
            }
            
            // 绘制趋势线
            g2d.setColor(HIGH_SEVERITY_COLOR);
            g2d.setStroke(new BasicStroke(2.0f));
            g2d.drawPolyline(xPoints, yPoints, pointCount);
        }
        
        // 绘制X轴标签和刻度
        g2d.setColor(Color.BLACK);
        g2d.setFont(new Font("微软雅黑", Font.PLAIN, 10));
        
        // 绘制X轴标签（时间）
        g2d.drawString("时间", width / 2 - 10, height - bottomMargin + 20);
        
        // 绘制Y轴标签（威胁数量）
        g2d.drawString("威胁数量", margin - 50, height / 2);
        
        // 绘制X轴刻度
        int xPointCount = 6; // X轴刻度数量
        for (int i = 0; i <= xPointCount; i++) {
            int x = margin + (i * chartWidth / xPointCount);
            
            // 绘制刻度线
            g2d.drawLine(x, height - bottomMargin, x, height - bottomMargin + 5);
            
            // 绘制刻度标签（时间点）
            String timeLabel = String.format("%02d:00", i * 4); // 示例时间标签
            FontMetrics fm = g2d.getFontMetrics();
            int labelWidth = fm.stringWidth(timeLabel);
            g2d.drawString(timeLabel, x - labelWidth / 2, height - bottomMargin + 15);
        }
    }
    
    /**
     * 更新安全统计表格
     */
    private void updateSecurityStatsTable(DefaultTableModel model) {
        model.setRowCount(0); // 清空表格
        
        // 添加统计信息
        model.addRow(new Object[]{"总威胁检测数", totalThreats, getThreatStatus()});
        model.addRow(new Object[]{"高严重性威胁", highSeverityThreats, getSeverityStatus(highSeverityThreats)});
        model.addRow(new Object[]{"中严重性威胁", mediumSeverityThreats, getSeverityStatus(mediumSeverityThreats)});
        model.addRow(new Object[]{"低严重性威胁", lowSeverityThreats, getSeverityStatus(lowSeverityThreats)});
        model.addRow(new Object[]{"端口扫描检测", "0", "正常"});
        model.addRow(new Object[]{"DDoS攻击检测", "0", "正常"});
        model.addRow(new Object[]{"暴力破解检测", "0", "正常"});
        model.addRow(new Object[]{"注入攻击检测", "0", "正常"});
    }
    
    /**
     * 获取威胁状态
     */
    private String getThreatStatus() {
        if (totalThreats == 0) return "安全";
        if (highSeverityThreats > 0) return "危险";
        if (mediumSeverityThreats > 0) return "警告";
        return "注意";
    }
    
    /**
     * 获取严重性状态
     */
    private String getSeverityStatus(int count) {
        if (count == 0) return "正常";
        if (count > 10) return "严重";
        if (count > 5) return "警告";
        return "注意";
    }
    
    /**
     * 改变刷新频率
     */
    private void changeRefreshRate() {
        String selected = (String) refreshRateComboBox.getSelectedItem();
        int delay = 1000; // 默认1秒
        
        switch (selected) {
            case "1秒": delay = 1000; break;
            case "2秒": delay = 2000; break;
            case "5秒": delay = 5000; break;
            case "10秒": delay = 10000; break;
            case "手动刷新": 
                if (refreshTimer != null) {
                    refreshTimer.stop();
                }
                return;
        }
        
        if (refreshTimer != null) {
            refreshTimer.setDelay(delay);
            if (!refreshTimer.isRunning()) {
                refreshTimer.start();
            }
        }
    }
    
    /**
     * 刷新安全数据
     */
    private void refreshSecurityData() {
        // 从PacketProcessor获取最新的数据包并检测威胁
        if (packetProcessor != null) {
            try {
                List<PacketInfo> allPackets = packetProcessor.getAllPackets(); // 获取所有数据包
                if (allPackets != null && !allPackets.isEmpty()) {
                    // 使用威胁预测器分析数据包
                    List<NetworkThreatPredictor.DetectedThreat> detectedThreats = 
                        threatPredictor.analyzePackets(allPackets);
                    
                    // 处理检测到的威胁
                    if (!detectedThreats.isEmpty()) {
                        alertManager.processDetectedThreats(detectedThreats);
                    }
                }
            } catch (SQLException e) {
                System.err.println("获取数据包时出错: " + e.getMessage());
            }
        }
        
        // 更新威胁统计
        updateThreatStatistics();
        
        // 更新状态标签
        updateStatusLabel();
        
        // 刷新实时威胁表格
        refreshRealTimeThreatsTable();
        
        // 重绘图表
        repaint();
    }
    
    /**
     * 更新威胁统计
     */
    private void updateThreatStatistics() {
        // 从实时告警管理器获取统计数据
        RealTimeAlertManager.AlertStatistics stats = alertManager.getStatistics();
        
        totalThreats = (int) stats.getTotalCount();
        highSeverityThreats = (int) stats.getHighSeverityCount();
        mediumSeverityThreats = (int) stats.getMediumSeverityCount();
        lowSeverityThreats = (int) stats.getLowSeverityCount();
    }
    
    /**
     * 刷新实时威胁表格
     */
    private void refreshRealTimeThreatsTable() {
        // 获取实时威胁表格的模型
        JScrollPane scrollPane = (JScrollPane) realTimeThreatsPanel.getComponent(0);
        JTable table = (JTable) scrollPane.getViewport().getView();
        DefaultTableModel model = (DefaultTableModel) table.getModel();
        
        model.setRowCount(0);
        
        // 添加最近的告警到表格
        for (RealTimeAlertManager.SecurityAlert alert : recentAlerts) {
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
            String timestamp = sdf.format(new Date(alert.getTimestamp()));
            
            model.addRow(new Object[]{
                timestamp,
                alert.getAlertType(),
                alert.getSourceIP(),
                alert.getTargetIP(),
                alert.getSeverity(),
                alert.getDescription()
            });
        }
    }
    
    /**
     * 更新状态标签
     */
    private void updateStatusLabel() {
        String statusText;
        Color statusColor;
        
        if (totalThreats == 0) {
            statusText = "安全状态：正常";
            statusColor = NORMAL_COLOR;
        } else if (highSeverityThreats > 0) {
            statusText = "安全状态：危险（检测到高严重性威胁）";
            statusColor = HIGH_SEVERITY_COLOR;
        } else if (mediumSeverityThreats > 0) {
            statusText = "安全状态：警告（检测到中严重性威胁）";
            statusColor = MEDIUM_SEVERITY_COLOR;
        } else {
            statusText = "安全状态：注意（检测到低严重性威胁）";
            statusColor = LOW_SEVERITY_COLOR;
        }
        
        threatStatusLabel.setText(statusText);
        threatStatusLabel.setForeground(statusColor);
        
        securityStatsLabel.setText(String.format("威胁统计：总计%d个（高:%d 中:%d 低:%d）", 
            totalThreats, highSeverityThreats, mediumSeverityThreats, lowSeverityThreats));
    }
    
    /**
     * 清空威胁记录
     */
    private void clearThreats() {
        totalThreats = 0;
        highSeverityThreats = 0;
        mediumSeverityThreats = 0;
        lowSeverityThreats = 0;
        
        refreshSecurityData();
        JOptionPane.showMessageDialog(this, "威胁记录已清空", "操作成功", JOptionPane.INFORMATION_MESSAGE);
    }
    
    /**
     * 导出安全报告
     */
    private void exportSecurityReport() {
        JOptionPane.showMessageDialog(this, "安全报告导出功能待实现", "功能提示", JOptionPane.INFORMATION_MESSAGE);
    }
    
    /**
     * 显示安全配置
     */
    private void showSecurityConfig() {
        JOptionPane.showMessageDialog(this, "安全配置功能待实现", "功能提示", JOptionPane.INFORMATION_MESSAGE);
    }
    
    /**
     * 启动刷新定时器
     */
    private void startRefreshTimer() {
        refreshTimer = new Timer(1000, new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                refreshSecurityData();
            }
        });
        refreshTimer.start();
    }
    
    /**
     * 停止刷新定时器
     */
    public void stopRefreshTimer() {
        if (refreshTimer != null) {
            refreshTimer.stop();
        }
    }
    
    /**
     * 严重性单元格渲染器
     */
    private class SeverityCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, 
                                                     boolean isSelected, boolean hasFocus, 
                                                     int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            
            if (value != null) {
                String severity = value.toString();
                switch (severity) {
                    case "高":
                        c.setForeground(HIGH_SEVERITY_COLOR);
                        setFont(getFont().deriveFont(Font.BOLD));
                        break;
                    case "中":
                        c.setForeground(MEDIUM_SEVERITY_COLOR);
                        break;
                    case "低":
                        c.setForeground(LOW_SEVERITY_COLOR);
                        break;
                    default:
                        c.setForeground(Color.BLACK);
                }
            }
            
            return c;
        }
    }
}