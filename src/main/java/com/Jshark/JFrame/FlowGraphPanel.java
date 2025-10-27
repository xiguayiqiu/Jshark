package com.Jshark.JFrame;

import com.Jshark.FlowGraphManager;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.util.List;

/**
 * 流量图显示面板 - 显示网络流量统计图表
 */
public class FlowGraphPanel extends JPanel {
    
    // 该字段已移除，因未使用
    private final FlowGraphManager flowGraphManager;
    
    // UI组件
    private JLabel realTimeRateLabel;
    private JPanel protocolChartPanel;
    private JPanel trafficTrendPanel;
    private JPanel sessionStatsPanel;
    private Timer refreshTimer;
    private JComboBox<String> refreshRateComboBox;
    private JLabel totalStatsLabel;
    
    // 图表颜色
    private final Color[] CHART_COLORS = {
        new Color(65, 105, 225),   // 蓝色
        new Color(220, 20, 60),    // 红色
        new Color(50, 205, 50),    // 绿色
        new Color(255, 165, 0),    // 橙色
        new Color(138, 43, 226),   // 紫色
        new Color(255, 215, 0),    // 金色
        new Color(0, 191, 255),    // 深天蓝
        new Color(255, 99, 71)     // 番茄红
    };
    
    public FlowGraphPanel(FlowGraphManager flowGraphManager) {
        this.flowGraphManager = flowGraphManager;
        
        initializeUI();
        startRefreshTimer();
    }
    
    /**
     * 初始化UI界面
     */
    private void initializeUI() {
        setLayout(new BorderLayout());
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        // 创建顶部实时统计面板
        JPanel topPanel = createTopPanel();
        add(topPanel, BorderLayout.NORTH);
        
        // 创建主内容面板（选项卡）
        JTabbedPane tabbedPane = new JTabbedPane();
        
        // 协议分布选项卡
        protocolChartPanel = createProtocolChartPanel();
        tabbedPane.addTab("协议分布", protocolChartPanel);
        
        // 流量趋势选项卡
        trafficTrendPanel = createTrafficTrendPanel();
        tabbedPane.addTab("流量趋势", trafficTrendPanel);
        
        // 会话统计选项卡
        sessionStatsPanel = createSessionStatsPanel();
        tabbedPane.addTab("会话统计", sessionStatsPanel);
        
        add(tabbedPane, BorderLayout.CENTER);
        
        // 创建底部控制面板
        JPanel bottomPanel = createBottomPanel();
        add(bottomPanel, BorderLayout.SOUTH);
    }
    
    /**
     * 创建顶部实时统计面板
     */
    private JPanel createTopPanel() {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        panel.setBorder(BorderFactory.createTitledBorder("实时流量统计"));
        
        realTimeRateLabel = new JLabel("正在初始化...");
        realTimeRateLabel.setFont(new Font("微软雅黑", Font.BOLD, 14));
        realTimeRateLabel.setForeground(Color.BLUE);
        
        panel.add(realTimeRateLabel);
        
        return panel;
    }
    
    /**
     * 创建协议分布图表面板
     */
    private JPanel createProtocolChartPanel() {
        JPanel panel = new JPanel(new BorderLayout()) {
            @Override
            protected void paintComponent(Graphics g) {
                super.paintComponent(g);
                drawProtocolChart(g);
            }
        };
        
        panel.setBorder(BorderFactory.createTitledBorder("协议分布图"));
        panel.setPreferredSize(new Dimension(600, 400));
        
        return panel;
    }
    
    /**
     * 创建流量趋势图表面板
     */
    private JPanel createTrafficTrendPanel() {
        JPanel panel = new JPanel(new BorderLayout()) {
            @Override
            protected void paintComponent(Graphics g) {
                super.paintComponent(g);
                drawTrafficTrendChart(g);
            }
        };
        
        panel.setBorder(BorderFactory.createTitledBorder("流量趋势图"));
        panel.setPreferredSize(new Dimension(600, 400));
        
        return panel;
    }
    
    /**
     * 创建会话统计面板
     */
    private JPanel createSessionStatsPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBorder(BorderFactory.createTitledBorder("会话流量统计"));
        
        // 创建会话统计表格
        String[] columnNames = {"源地址", "目标地址", "包数量", "总字节数", "持续时间", "包/秒"};
        DefaultTableModel model = new DefaultTableModel(columnNames, 0);
        JTable table = new JTable(model);
        
        // 设置表格属性
        table.setRowHeight(25);
        table.setAutoCreateRowSorter(true);
        
        JScrollPane scrollPane = new JScrollPane(table);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        return panel;
    }
    
    /**
     * 创建底部控制面板
     */
    private JPanel createBottomPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        
        // 左侧统计信息
        totalStatsLabel = new JLabel("统计信息加载中...");
        totalStatsLabel.setFont(new Font("微软雅黑", Font.PLAIN, 12));
        panel.add(totalStatsLabel, BorderLayout.WEST);
        
        // 右侧控制按钮
        JPanel controlPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        
        // 刷新频率设置
        JLabel refreshLabel = new JLabel("刷新频率:");
        refreshRateComboBox = new JComboBox<>(new String[]{"1秒", "2秒", "5秒", "10秒", "手动刷新"});
        refreshRateComboBox.setSelectedIndex(0);
        refreshRateComboBox.addActionListener(e -> changeRefreshRate());
        
        JButton refreshButton = new JButton("立即刷新");
        JButton resetButton = new JButton("重置统计");
        JButton exportButton = new JButton("导出数据");
        
        refreshButton.addActionListener(e -> refreshCharts());
        resetButton.addActionListener(e -> resetStatistics());
        exportButton.addActionListener(e -> exportData());
        
        controlPanel.add(refreshLabel);
        controlPanel.add(refreshRateComboBox);
        controlPanel.add(refreshButton);
        controlPanel.add(resetButton);
        controlPanel.add(exportButton);
        
        panel.add(controlPanel, BorderLayout.EAST);
        
        return panel;
    }
    
    /**
     * 绘制协议分布柱状图
     */
    private void drawProtocolChart(Graphics g) {
        Graphics2D g2d = (Graphics2D) g;
        g2d.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        
        int width = getWidth();
        int height = getHeight();
        
        // 绘制标题
        g2d.setFont(new Font("微软雅黑", Font.BOLD, 16));
        g2d.setColor(Color.BLACK);
        g2d.drawString("协议分布柱状图", width / 2 - 50, 30);
        
        // 获取协议统计数据
        List<FlowGraphManager.ProtocolStats> protocolStats = flowGraphManager.getProtocolDistributionData();
        if (protocolStats.isEmpty()) {
            // 显示提示信息
            g2d.setColor(Color.RED);
            g2d.setFont(new Font("微软雅黑", Font.BOLD, 16));
            String text = "等待数据中...";
            FontMetrics fm = g2d.getFontMetrics();
            int textWidth = fm.stringWidth(text);
            int textHeight = fm.getHeight();
            g2d.drawString(text, (width - textWidth) / 2, (height + textHeight) / 2 - 20);
            
            g2d.setColor(Color.GRAY);
            g2d.setFont(new Font("微软雅黑", Font.PLAIN, 12));
            String hint = "请先开始抓包以生成流量数据";
            int hintWidth = fm.stringWidth(hint);
            g2d.drawString(hint, (width - hintWidth) / 2, (height + textHeight) / 2 + 10);
            return;
        }
        
        // 计算总包数和最大包数
        int totalPackets = protocolStats.stream().mapToInt(FlowGraphManager.ProtocolStats::getPacketCount).sum();
        int maxPackets = protocolStats.stream().mapToInt(FlowGraphManager.ProtocolStats::getPacketCount).max().orElse(1);
        
        // 设置图表区域
        int margin = 80;
        int chartWidth = width - margin * 2;
        int chartHeight = height - margin * 2;
        
        // 绘制网格线
        g2d.setColor(new Color(240, 240, 240));
        for (int i = 0; i <= 5; i++) {
            int y = height - margin - (i * chartHeight / 5);
            g2d.drawLine(margin, y, width - margin, y);
        }
        
        // 绘制坐标轴
        g2d.setColor(Color.BLACK);
        g2d.drawLine(margin, height - margin, margin, margin); // Y轴
        g2d.drawLine(margin, height - margin, width - margin, height - margin); // X轴
        
        // 绘制Y轴刻度
        g2d.setFont(new Font("微软雅黑", Font.PLAIN, 10));
        for (int i = 0; i <= 5; i++) {
            int y = height - margin - (i * chartHeight / 5);
            int value = maxPackets * i / 5;
            
            g2d.drawLine(margin - 5, y, margin, y);
            g2d.drawString(String.valueOf(value), margin - 30, y + 5);
        }
        
        // 绘制柱状图
        int barCount = protocolStats.size();
        int barWidth = Math.min(40, chartWidth / Math.max(barCount, 1) - 10);
        int spacing = (chartWidth - barCount * barWidth) / (barCount + 1);
        
        int colorIndex = 0;
        for (int i = 0; i < barCount; i++) {
            FlowGraphManager.ProtocolStats stat = protocolStats.get(i);
            int barHeight = (int) ((double) stat.getPacketCount() / maxPackets * chartHeight);
            int barX = margin + spacing + i * (barWidth + spacing);
            int barY = height - margin - barHeight;
            
            // 绘制柱子
            g2d.setColor(CHART_COLORS[colorIndex % CHART_COLORS.length]);
            g2d.fillRect(barX, barY, barWidth, barHeight);
            
            // 绘制柱子边框
            g2d.setColor(Color.BLACK);
            g2d.drawRect(barX, barY, barWidth, barHeight);
            
            // 绘制协议名称标签
            g2d.setColor(Color.BLACK);
            g2d.setFont(new Font("微软雅黑", Font.PLAIN, 10));
            String protocolName = stat.getProtocol();
            FontMetrics fm = g2d.getFontMetrics();
            int nameWidth = fm.stringWidth(protocolName);
            g2d.drawString(protocolName, barX + (barWidth - nameWidth) / 2, height - margin + 15);
            
            // 绘制包数量标签
            g2d.setColor(Color.DARK_GRAY);
            g2d.setFont(new Font("微软雅黑", Font.BOLD, 10));
            String countText = String.valueOf(stat.getPacketCount());
            int countWidth = fm.stringWidth(countText);
            g2d.drawString(countText, barX + (barWidth - countWidth) / 2, barY - 5);
            
            // 绘制百分比标签
            double percentage = (double) stat.getPacketCount() / totalPackets * 100;
            String percentText = String.format("%.1f%%", percentage);
            int percentWidth = fm.stringWidth(percentText);
            g2d.setColor(new Color(0, 0, 139)); // 深蓝色
            g2d.drawString(percentText, barX + (barWidth - percentWidth) / 2, barY - 20);
            
            colorIndex++;
        }
        
        // 绘制图例
        int legendX = width - 150;
        int legendY = 60;
        
        g2d.setFont(new Font("微软雅黑", Font.BOLD, 12));
        g2d.setColor(Color.BLACK);
        g2d.drawString("协议图例", legendX, legendY - 10);
        
        for (int i = 0; i < Math.min(barCount, 8); i++) {
            FlowGraphManager.ProtocolStats stat = protocolStats.get(i);
            
            g2d.setColor(CHART_COLORS[i % CHART_COLORS.length]);
            g2d.fillRect(legendX, legendY + i * 20, 15, 15);
            
            g2d.setColor(Color.BLACK);
            g2d.setFont(new Font("微软雅黑", Font.PLAIN, 10));
            String legendText = String.format("%s (%d)", stat.getProtocol(), stat.getPacketCount());
            g2d.drawString(legendText, legendX + 20, legendY + i * 20 + 12);
        }
    }
    
    /**
     * 绘制流量趋势折线图
     */
    private void drawTrafficTrendChart(Graphics g) {
        Graphics2D g2d = (Graphics2D) g;
        g2d.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        
        int width = getWidth();
        int height = getHeight();
        
        // 绘制标题
        g2d.setFont(new Font("微软雅黑", Font.BOLD, 16));
        g2d.setColor(Color.BLACK);
        g2d.drawString("流量趋势图", width / 2 - 40, 30);
        
        // 获取流量趋势数据
        List<FlowGraphManager.TimeWindowStats> trendData = flowGraphManager.getTrafficTrendData();
        if (trendData.isEmpty()) {
            // 显示提示信息
            g2d.setColor(Color.RED);
            g2d.setFont(new Font("微软雅黑", Font.BOLD, 16));
            String text = "等待数据中...";
            FontMetrics fm = g2d.getFontMetrics();
            int textWidth = fm.stringWidth(text);
            int textHeight = fm.getHeight();
            g2d.drawString(text, (width - textWidth) / 2, (height + textHeight) / 2 - 20);
            
            g2d.setColor(Color.GRAY);
            g2d.setFont(new Font("微软雅黑", Font.PLAIN, 12));
            String hint = "请先开始抓包以生成流量数据";
            int hintWidth = fm.stringWidth(hint);
            g2d.drawString(hint, (width - hintWidth) / 2, (height + textHeight) / 2 + 10);
            return;
        }
        
        // 设置图表区域
        int margin = 60;
        int chartWidth = width - margin * 2;
        int chartHeight = height - margin * 2;
        
        // 计算最大流量值
        long maxBytes = trendData.stream().mapToLong(FlowGraphManager.TimeWindowStats::getTotalBytes).max().orElse(1);
        
        // 绘制网格线
        g2d.setColor(new Color(240, 240, 240));
        for (int i = 0; i <= 5; i++) {
            int y = height - margin - (i * chartHeight / 5);
            g2d.drawLine(margin, y, width - margin, y);
        }
        
        // 绘制坐标轴
        g2d.setColor(Color.BLACK);
        g2d.drawLine(margin, height - margin, margin, margin); // Y轴
        g2d.drawLine(margin, height - margin, width - margin, height - margin); // X轴
        
        // 绘制Y轴刻度
        g2d.setFont(new Font("微软雅黑", Font.PLAIN, 10));
        for (int i = 0; i <= 5; i++) {
            int y = height - margin - (i * chartHeight / 5);
            long value = maxBytes * i / 5;
            
            g2d.drawLine(margin - 5, y, margin, y);
            g2d.drawString(com.Jshark.util.SizeFormatter.formatBytes(value), margin - 65, y + 5);
        }
        
        // 绘制折线
        g2d.setColor(new Color(30, 144, 255)); // 道奇蓝
        g2d.setStroke(new BasicStroke(2.5f));
        
        int pointCount = trendData.size();
        int[] xPoints = new int[pointCount];
        int[] yPoints = new int[pointCount];
        
        for (int i = 0; i < pointCount; i++) {
            FlowGraphManager.TimeWindowStats stat = trendData.get(i);
            
            xPoints[i] = margin + (i * chartWidth / Math.max(1, pointCount - 1));
            yPoints[i] = height - margin - (int) ((double) stat.getTotalBytes() / maxBytes * chartHeight);
            
            // 绘制数据点
            g2d.setColor(new Color(70, 130, 180)); // 钢蓝色
            g2d.fillOval(xPoints[i] - 4, yPoints[i] - 4, 8, 8);
            g2d.setColor(Color.WHITE);
            g2d.fillOval(xPoints[i] - 2, yPoints[i] - 2, 4, 4);
            
            // 绘制数据标签（显示流量值）
            if (i % 2 == 0 || i == pointCount - 1) { // 每隔一个点或最后一个点显示
                g2d.setColor(Color.DARK_GRAY);
                g2d.setFont(new Font("微软雅黑", Font.PLAIN, 9));
                String dataLabel = com.Jshark.util.SizeFormatter.formatBytes(stat.getTotalBytes());
                FontMetrics fm = g2d.getFontMetrics();
                int labelWidth = fm.stringWidth(dataLabel);
                g2d.drawString(dataLabel, xPoints[i] - labelWidth / 2, yPoints[i] - 8);
            }
            
            // 绘制时间标签（每隔几个点显示一次）
            if (i % 3 == 0 || i == pointCount - 1) {
                g2d.setColor(Color.GRAY);
                g2d.setFont(new Font("微软雅黑", Font.PLAIN, 10));
                String timeLabel = stat.getFormattedTime();
                FontMetrics fm = g2d.getFontMetrics();
                int labelWidth = fm.stringWidth(timeLabel);
                g2d.drawString(timeLabel, xPoints[i] - labelWidth / 2, height - margin + 20);
            }
        }
        
        // 绘制折线
        g2d.setColor(new Color(30, 144, 255));
        g2d.setStroke(new BasicStroke(2.5f));
        g2d.drawPolyline(xPoints, yPoints, pointCount);
        
        // 绘制区域填充（渐变效果）
        if (pointCount > 1) {
            GradientPaint gradient = new GradientPaint(
                margin, height - margin, new Color(30, 144, 255, 50),
                margin, margin, new Color(30, 144, 255, 20)
            );
            g2d.setPaint(gradient);
            
            int[] areaXPoints = new int[pointCount + 2];
            int[] areaYPoints = new int[pointCount + 2];
            
            System.arraycopy(xPoints, 0, areaXPoints, 0, pointCount);
            System.arraycopy(yPoints, 0, areaYPoints, 0, pointCount);
            
            areaXPoints[pointCount] = xPoints[pointCount - 1];
            areaYPoints[pointCount] = height - margin;
            areaXPoints[pointCount + 1] = xPoints[0];
            areaYPoints[pointCount + 1] = height - margin;
            
            g2d.fillPolygon(areaXPoints, areaYPoints, pointCount + 2);
        }
    }
    
    /**
     * 刷新图表
     */
    private void refreshCharts() {
        // 检查是否有数据
        boolean hasData = !flowGraphManager.getProtocolDistributionData().isEmpty() || 
                         !flowGraphManager.getTrafficTrendData().isEmpty() || 
                         !flowGraphManager.getSessionFlowData().isEmpty();
        
        if (!hasData) {
            // 显示提示信息
            realTimeRateLabel.setText("等待数据中...请先开始抓包");
            realTimeRateLabel.setForeground(Color.RED);
            
            // 重绘图表显示提示信息
            protocolChartPanel.repaint();
            trafficTrendPanel.repaint();
            
            // 清空会话统计表格
            JTable table = (JTable) ((JScrollPane) sessionStatsPanel.getComponent(0)).getViewport().getView();
            DefaultTableModel model = (DefaultTableModel) table.getModel();
            model.setRowCount(0);
            
            return;
        }
        
        // 有数据时恢复正常显示
        realTimeRateLabel.setForeground(Color.BLUE);
        
        // 更新实时统计
        FlowGraphManager.TrafficRate rate = flowGraphManager.getCurrentTrafficRate();
        String rateText = String.format("实时速率: %.1f 包/秒, %s/秒", 
            rate.getPacketsPerSecond(), 
            com.Jshark.util.SizeFormatter.formatBytes((long) rate.getBytesPerSecond()));
        realTimeRateLabel.setText(rateText);
        
        // 重绘图表
        protocolChartPanel.repaint();
        trafficTrendPanel.repaint();
        
        // 更新会话统计表格
        updateSessionStatsTable();
        
        // 更新统计信息显示
        updateTotalStats();
    }
    
    /**
     * 更新会话统计表格
     */
    private void updateSessionStatsTable() {
        JTable table = (JTable) ((JScrollPane) sessionStatsPanel.getComponent(0)).getViewport().getView();
        DefaultTableModel model = (DefaultTableModel) table.getModel();
        
        // 清空表格
        model.setRowCount(0);
        
        // 获取会话统计数据
        List<FlowGraphManager.SessionFlowStats> sessionStats = flowGraphManager.getSessionFlowData();
        
        // 填充数据
        for (FlowGraphManager.SessionFlowStats stat : sessionStats) {
            model.addRow(new Object[]{
                stat.getSource(),
                stat.getDestination(),
                stat.getPacketCount(),
                com.Jshark.util.SizeFormatter.formatBytes(stat.getTotalBytes()),
                formatDuration(stat.getDuration()),
                String.format("%.1f", stat.getPacketsPerSecond())
            });
        }
    }
    
    /**
     * 改变刷新频率
     */
    private void changeRefreshRate() {
        if (refreshTimer != null) {
            refreshTimer.stop();
        }
        
        String selected = (String) refreshRateComboBox.getSelectedItem();
        int interval;
        
        switch (selected) {
            case "1秒": interval = 1000; break;
            case "2秒": interval = 2000; break;
            case "5秒": interval = 5000; break;
            case "10秒": interval = 10000; break;
            default: interval = 0; // 手动刷新
        }
        
        if (interval > 0) {
            refreshTimer = new Timer(interval, e -> refreshCharts());
            refreshTimer.start();
        }
    }
    
    /**
     * 重置统计信息
     */
    private void resetStatistics() {
        flowGraphManager.resetRealTimeStats();
        refreshCharts();
    }
    
    /**
     * 导出数据
     */
    private void exportData() {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("导出流量统计数据");
        fileChooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("CSV文件 (*.csv)", "csv"));
        
        int userSelection = fileChooser.showSaveDialog(this);
        
        if (userSelection == JFileChooser.APPROVE_OPTION) {
            try {
                java.io.File file = fileChooser.getSelectedFile();
                if (!file.getName().toLowerCase().endsWith(".csv")) {
                    file = new java.io.File(file.getAbsolutePath() + ".csv");
                }
                
                exportToCsv(file);
                JOptionPane.showMessageDialog(this, "数据导出成功！", "导出完成", JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "导出失败：" + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
            }
        }
    }
    
    /**
     * 导出数据到CSV文件
     */
    private void exportToCsv(java.io.File file) throws java.io.IOException {
        try (java.io.PrintWriter writer = new java.io.PrintWriter(file, "UTF-8")) {
            // 写入协议分布数据
            writer.println("协议分布统计");
            writer.println("协议,包数量,百分比");
            List<FlowGraphManager.ProtocolStats> protocolStats = flowGraphManager.getProtocolDistributionData();
            for (FlowGraphManager.ProtocolStats stat : protocolStats) {
                writer.println(String.format("%s,%d,%.2f%%", 
                    stat.getProtocol(), stat.getPacketCount(), 
                    (double) stat.getPacketCount() / protocolStats.stream().mapToInt(FlowGraphManager.ProtocolStats::getPacketCount).sum() * 100));
            }
            
            writer.println();
            
            // 写入流量趋势数据
            writer.println("流量趋势统计");
            writer.println("时间窗口,包数量,总字节数");
            List<FlowGraphManager.TimeWindowStats> trendData = flowGraphManager.getTrafficTrendData();
            for (FlowGraphManager.TimeWindowStats stat : trendData) {
                writer.println(String.format("%s,%d,%d", 
                    stat.getFormattedTime(), stat.getPacketCount(), stat.getTotalBytes()));
            }
            
            writer.println();
            
            // 写入会话统计
            writer.println("会话流量统计");
            writer.println("源地址,目标地址,包数量,总字节数,持续时间,包/秒");
            List<FlowGraphManager.SessionFlowStats> sessionStats = flowGraphManager.getSessionFlowData();
            for (FlowGraphManager.SessionFlowStats stat : sessionStats) {
                writer.println(String.format("%s,%s,%d,%d,%d,%.1f", 
                    stat.getSource(), stat.getDestination(), stat.getPacketCount(), 
                    stat.getTotalBytes(), stat.getDuration(), stat.getPacketsPerSecond()));
            }
        }
    }
    
    /**
     * 更新统计信息显示
     */
    private void updateTotalStats() {
        List<FlowGraphManager.ProtocolStats> protocolStats = flowGraphManager.getProtocolDistributionData();
        List<FlowGraphManager.TimeWindowStats> trendData = flowGraphManager.getTrafficTrendData();
        List<FlowGraphManager.SessionFlowStats> sessionStats = flowGraphManager.getSessionFlowData();
        
        if (protocolStats.isEmpty() && trendData.isEmpty() && sessionStats.isEmpty()) {
            totalStatsLabel.setText("暂无统计数据");
            return;
        }
        
        int totalPackets = protocolStats.stream().mapToInt(FlowGraphManager.ProtocolStats::getPacketCount).sum();
        long totalBytes = trendData.stream().mapToLong(FlowGraphManager.TimeWindowStats::getTotalBytes).sum();
        int sessionCount = sessionStats.size();
        
        String statsText = String.format("总包数: %d | 总流量: %s | 会话数: %d", 
            totalPackets, com.Jshark.util.SizeFormatter.formatBytes(totalBytes), sessionCount);
        totalStatsLabel.setText(statsText);
    }
    
    /**
     * 格式化持续时间
     */
    private String formatDuration(long duration) {
        if (duration < 1000) return duration + "ms";
        return String.format("%.1fs", duration / 1000.0);
    }
    
    /**
     * 启动刷新定时器
     */
    private void startRefreshTimer() {
        refreshTimer = new Timer(1000, new ActionListener() { // 每秒刷新一次
            @Override
            public void actionPerformed(ActionEvent e) {
                refreshCharts();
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
     * 添加数据包到流量统计
     */
    public void addPacket(com.Jshark.PacketInfo packetInfo) {
        flowGraphManager.addPacket(packetInfo);
    }
}