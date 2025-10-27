package com.Jshark.JFrame;

import com.Jshark.PacketInfo;
import com.Jshark.PacketProcessor;
import com.Jshark.StreamTracker;
import com.Jshark.NetworkThreatPredictor;
import com.Jshark.ConfigValidator;

import javax.imageio.ImageIO;
import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.awt.datatransfer.*;
import java.awt.dnd.*;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.io.File;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.FileWriter;
import java.io.IOException;
import javax.swing.filechooser.FileNameExtensionFilter;
import com.Jshark.PacketProcessor.CaptureCallback;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.PcapNetworkInterface;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;

public class JFshark extends JFrame {
    private JTable packetTable;
    private DefaultTableModel tableModel;
    private JTextArea detailArea;
    private JTextArea byteStreamArea;
    private JTextArea threatArea; // 威胁检测信息区域
    private PacketProcessor packetProcessor;
    private JLabel statusLabel;
    private StreamTracker streamTracker;
    private NetworkThreatPredictor threatPredictor;
    private JLabel currentConfigLabel; // 当前配置文件标签

    // 网卡设备映射表，用于存储pcap4j设备和Java NetworkInterface的对应关系
    private Map<String, String> networkInterfaceNames = new HashMap<>();
    
    public JFshark() {
        super("JShark - 网络数据包分析器");
        
        // 设置窗口图标
        try {
            InputStream iconStream = getClass().getResourceAsStream("/icon.png");
            if (iconStream != null) {
                ImageIcon icon = new ImageIcon(ImageIO.read(iconStream));
                setIconImage(icon.getImage());
            }
        } catch (Exception e) {
            System.err.println("无法加载图标: " + e.getMessage());
        }
        
        // 设置窗口大小和位置
        setSize(1200, 800);
        setLocationRelativeTo(null);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        loadAndSetIcoIcon();
        
        // 初始化网卡名称映射表
        initializeNetworkInterfaceMap();

        // 初始化数据包处理器
        try {
            packetProcessor = new PacketProcessor(new CaptureCallback() {
                @Override
                public void onPacketCaptured(PacketInfo packetInfo) {
                    // 在Swing事件调度线程中更新UI
                    SwingUtilities.invokeLater(() -> {
                        tableModel.addRow(new Object[]{
                                packetInfo.getNumber(),
                                packetInfo.getTimeStr(),
                                packetInfo.getSource(),
                                packetInfo.getDestination(),
                                packetInfo.getProtocol(),
                                packetInfo.getLength(),
                                packetInfo.getInfo()
                        });
                        statusLabel.setText("正在抓包... - 已捕获 " + packetInfo.getNumber() + " 个数据包");
                    });
                }
                
                @Override
                public void onCaptureStarted() {
                    SwingUtilities.invokeLater(() -> {
                        statusLabel.setText("正在抓包... - 已捕获 0 个数据包");
                        tableModel.setRowCount(0); // 清空表格
                    });
                }
                
                @Override
                public void onCapturePaused() {
                    SwingUtilities.invokeLater(() -> {
                        statusLabel.setText("抓包已暂停");
                    });
                }
                
                @Override
                public void onCaptureResumed() {
                    SwingUtilities.invokeLater(() -> {
                        statusLabel.setText("正在抓包... - 已捕获 " + (tableModel.getRowCount()) + " 个数据包");
                    });
                }
                
                @Override
                public void onCaptureStopped() {
                    SwingUtilities.invokeLater(() -> {
                        statusLabel.setText("就绪 - 抓包已停止");
                    });
                }
            });
        } catch (SQLException e) {
            JOptionPane.showMessageDialog(this, "数据库初始化失败: " + e.getMessage(), 
                    "错误", JOptionPane.ERROR_MESSAGE);
            e.printStackTrace();
        }

        // 初始化流跟踪器 - 使用PacketProcessor中的streamTracker
        streamTracker = packetProcessor.getStreamTracker();
        
        // 初始化威胁预测器
        threatPredictor = new NetworkThreatPredictor();

        // 创建菜单栏
        createMenuBar();

        // 创建主内容面板（包含数据包列表）
        createMainPanel();

        // 添加示例数据
        addSampleData();
        
        // 添加文件拖拽支持
        enableFileDrop();
    }
    
    // 应用FlatLaf特定设置方法已移除
    
    // 启用文件拖放功能
    private void enableFileDrop() {
        // 使用TransferHandler作为更可靠的拖放解决方案
        TransferHandler fileTransferHandler = new TransferHandler() {
            @Override
            public boolean canImport(TransferSupport support) {
                // 检查是否支持文件拖放
                return support.isDataFlavorSupported(DataFlavor.javaFileListFlavor);
            }
            
            @Override
            public boolean importData(TransferSupport support) {
                if (!canImport(support)) {
                    return false;
                }
                
                try {
                    System.out.println("TransferHandler: 文件拖放事件触发");
                    
                    Transferable transferable = support.getTransferable();
                    @SuppressWarnings("unchecked")
                    List<File> fileList = (List<File>) transferable.getTransferData(DataFlavor.javaFileListFlavor);
                    
                    if (fileList != null && !fileList.isEmpty()) {
                        File droppedFile = fileList.get(0);
                        System.out.println("TransferHandler: 拖放文件: " + droppedFile.getAbsolutePath());
                        
                        // 检查文件扩展名
                        String fileName = droppedFile.getName().toLowerCase();
                        if (fileName.endsWith(".pcap") || fileName.endsWith(".cap") || fileName.endsWith(".pcapng")) {
                            processDroppedFile(droppedFile);
                            return true;
                        } else {
                            JOptionPane.showMessageDialog(JFshark.this,
                                    "不支持的文件格式，请选择.pcap、.cap或.pcapng文件",
                                    "错误", JOptionPane.ERROR_MESSAGE);
                        }
                    }
                } catch (Exception e) {
                    System.err.println("TransferHandler拖放处理错误: " + e.getMessage());
                    e.printStackTrace();
                }
                
                return false;
            }
        };
        
        // 为窗口设置TransferHandler（JFrame是JComponent的子类）
        this.setTransferHandler(fileTransferHandler);
        
        // 为内容面板设置TransferHandler（需要检查是否为JComponent）
        Container contentPane = getContentPane();
        if (contentPane instanceof JComponent) {
            ((JComponent) contentPane).setTransferHandler(fileTransferHandler);
        }
        
        // 为表格组件设置TransferHandler（JTable是JComponent的子类）
        if (packetTable != null) {
            packetTable.setTransferHandler(fileTransferHandler);
        }
        
        // 为工具栏设置TransferHandler（如果存在）
        Component[] components = getContentPane().getComponents();
        for (Component comp : components) {
            if (comp instanceof JComponent) {
                ((JComponent) comp).setTransferHandler(fileTransferHandler);
            }
        }
        
        System.out.println("TransferHandler文件拖放功能已完全启用");
        
        // 同时保留原有的DropTarget实现作为备用
        enableDropTargetAsBackup();
    }
    
    // 保留原有的DropTarget实现作为备用方案
    private void enableDropTargetAsBackup() {
        DropTargetListener dropListener = new DropTargetListener() {
            @Override
            public void drop(DropTargetDropEvent dtde) {
                try {
                    System.out.println("DropTarget备用方案: 拖放事件触发");
                    
                    dtde.acceptDrop(DnDConstants.ACTION_COPY);
                    
                    Transferable transferable = dtde.getTransferable();
                    if (transferable.isDataFlavorSupported(DataFlavor.javaFileListFlavor)) {
                        @SuppressWarnings("unchecked")
                        List<File> fileList = (List<File>) transferable.getTransferData(DataFlavor.javaFileListFlavor);
                        
                        if (fileList != null && !fileList.isEmpty()) {
                            File droppedFile = fileList.get(0);
                            System.out.println("DropTarget备用方案: 拖放文件: " + droppedFile.getAbsolutePath());
                            
                            String fileName = droppedFile.getName().toLowerCase();
                            if (fileName.endsWith(".pcap") || fileName.endsWith(".cap") || fileName.endsWith(".pcapng")) {
                                processDroppedFile(droppedFile);
                            }
    }
                        dtde.dropComplete(true);
                    } else {
                        dtde.dropComplete(false);
                    }
                } catch (Exception e) {
                    System.err.println("DropTarget备用方案错误: " + e.getMessage());
                    dtde.dropComplete(false);
                }
            }
            
            @Override
            public void dragEnter(DropTargetDragEvent dtde) {
                System.out.println("DropTarget备用方案: 拖拽进入窗口");
                if (dtde.isDataFlavorSupported(DataFlavor.javaFileListFlavor)) {
                    dtde.acceptDrag(DnDConstants.ACTION_COPY);
                } else {
                    dtde.rejectDrag();
                }
            }
            
            @Override
            public void dragOver(DropTargetDragEvent dtde) {
                if (dtde.isDataFlavorSupported(DataFlavor.javaFileListFlavor)) {
                    dtde.acceptDrag(DnDConstants.ACTION_COPY);
                } else {
                    dtde.rejectDrag();
                }
            }
            
            @Override
            public void dragExit(DropTargetEvent dte) {
                System.out.println("DropTarget备用方案: 拖拽离开窗口");
            }
            
            @Override
            public void dropActionChanged(DropTargetDragEvent dtde) {}
        };
        
        try {
            new DropTarget(this, DnDConstants.ACTION_COPY, dropListener, true);
            
            Container contentPane = getContentPane();
            if (contentPane != null) {
                new DropTarget(contentPane, DnDConstants.ACTION_COPY, dropListener, true);
            }
            
            if (packetTable != null) {
                new DropTarget(packetTable, DnDConstants.ACTION_COPY, dropListener, true);
            }
            
            System.out.println("DropTarget备用方案已启用");
        } catch (Exception e) {
            System.err.println("设置DropTarget备用方案时出错: " + e.getMessage());
        }
    }
    
    // 处理拖拽的文件
    private void processDroppedFile(File file) {
        // 显示进度对话框
        JDialog progressDialog = new JDialog(this, "正在解析文件", true);
        JLabel progressLabel = new JLabel("正在解析 " + file.getName() + "...");
        JProgressBar progressBar = new JProgressBar();
        progressBar.setIndeterminate(true);
        
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
        panel.add(progressLabel, BorderLayout.NORTH);
        panel.add(progressBar, BorderLayout.CENTER);
        
        progressDialog.add(panel);
        progressDialog.pack();
        progressDialog.setLocationRelativeTo(this);
        
        // 在新线程中解析文件
        Thread parseThread = new Thread(() -> {
            try {
                // 清除当前表格数据
                SwingUtilities.invokeLater(() -> tableModel.setRowCount(0));
                
                // 解析文件
                packetProcessor.processPcapFile(file);
                
                // 加载数据包到表格
                List<PacketInfo> packets = packetProcessor.getAllPackets();
                SwingUtilities.invokeLater(() -> {
                    for (PacketInfo packet : packets) {
                        tableModel.addRow(new Object[]{
                                packet.getNumber(),
                                packet.getTimeStr(),
                                packet.getSource(),
                                packet.getDestination(),
                                packet.getProtocol(),
                                packet.getLength(),
                                packet.getInfo()
                        });
                    }
                    progressDialog.dispose();
                    // 更新状态栏显示数据包数量
                    statusLabel.setText("就绪 - 共 " + packets.size() + " 个数据包");
                    
                    // 显示详细的差异信息
                    showParsingDifferenceInfo(packets.size(), file.getName());
                });
            } catch (Exception e) {
                SwingUtilities.invokeLater(() -> {
                    progressDialog.dispose();
                    JOptionPane.showMessageDialog(JFshark.this, 
                            "文件解析失败: " + e.getMessage(),
                            "错误", JOptionPane.ERROR_MESSAGE);
                    e.printStackTrace();
                });
            }
        });
        
        parseThread.start();
        progressDialog.setVisible(true);
    }

    private void loadAndSetIcoIcon() {
        String icoPath = "icons/app.png";

        try (InputStream iconStream = getClass().getClassLoader().getResourceAsStream(icoPath)) {
            if (iconStream == null) {
                System.err.println("图标文件未找到！检查路径：" + icoPath);
                return;
            }

            Image icon = ImageIO.read(iconStream);
            setIconImage(icon);
            System.out.println("图标加载成功！");
        } catch (Exception e) {
            System.err.println("图标加载失败：" + e.getMessage());
            e.printStackTrace();
        }
    }

    // 菜单栏创建
    private void createMenuBar() {
        JMenuBar menuBar = new JMenuBar();

        // 文件菜单
        JMenu fileMenu = new JMenu("文件(F)");
        fileMenu.setMnemonic(KeyEvent.VK_F);

        JMenuItem openCaptureItem = new JMenuItem("打开抓包文件");
        JMenuItem saveCaptureItem = new JMenuItem("将抓包信息保存到数据库");
        JMenuItem loadDatabaseItem = new JMenuItem("读取数据库数据包文件");
        JMenuItem exitItem = new JMenuItem("退出");
        
        // 添加文件打开监听器
        openCaptureItem.addActionListener(e -> openCaptureFile());
        
        // 添加文件保存监听器
        saveCaptureItem.addActionListener(e -> saveToDatabase());
        
        // 添加数据库文件读取监听器
        loadDatabaseItem.addActionListener(e -> loadFromDatabase());

        openCaptureItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_O, InputEvent.META_DOWN_MASK));
        saveCaptureItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_S, InputEvent.META_DOWN_MASK));
        loadDatabaseItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_L, InputEvent.META_DOWN_MASK));
        exitItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_Q, InputEvent.META_DOWN_MASK));

        exitItem.addActionListener(e -> System.exit(0));

        fileMenu.add(openCaptureItem);
        fileMenu.add(saveCaptureItem);
        fileMenu.add(loadDatabaseItem);
        fileMenu.addSeparator();
        fileMenu.add(exitItem);

        // 捕获菜单
        JMenu captureMenu = new JMenu("捕获(C)");
        captureMenu.setMnemonic(KeyEvent.VK_C);

        JMenuItem startCaptureItem = new JMenuItem("开始捕获");
        JMenuItem pauseCaptureItem = new JMenuItem("暂停捕获");
        JMenuItem stopCaptureItem = new JMenuItem("停止捕获");
        JMenuItem captureOptionsItem = new JMenuItem("捕获选项");

        startCaptureItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_R, InputEvent.META_DOWN_MASK));
        pauseCaptureItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_R, InputEvent.META_DOWN_MASK | InputEvent.SHIFT_DOWN_MASK));
        stopCaptureItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_E, InputEvent.META_DOWN_MASK));
        
        // 添加开始捕获监听器
        startCaptureItem.addActionListener(e -> startCapture());
        
        // 添加暂停捕获监听器
        pauseCaptureItem.addActionListener(e -> pauseCapture());
        
        // 添加停止捕获监听器
        stopCaptureItem.addActionListener(e -> stopCapture());

        captureMenu.add(startCaptureItem);
        captureMenu.add(pauseCaptureItem);
        captureMenu.add(stopCaptureItem);
        captureMenu.addSeparator();
        captureMenu.add(captureOptionsItem);

        // 分析菜单
        JMenu analyzeMenu = new JMenu("分析(A)");
        analyzeMenu.setMnemonic(KeyEvent.VK_A);

        JMenuItem protocolStatsItem = new JMenuItem("协议统计");
        JMenuItem flowGraphItem = new JMenuItem("流量图");
        JMenuItem followStreamItem = new JMenuItem("跟踪流");
        JMenuItem threatPredictionItem = new JMenuItem("网络威胁预测");
        JMenuItem securityMonitorItem = new JMenuItem("安全监控");
        
        // 添加协议统计监听器
        protocolStatsItem.addActionListener(e -> showProtocolStatistics());
        
        // 添加流量图监听器
        flowGraphItem.addActionListener(e -> showFlowGraph());
        
        // 添加跟踪流监听器
        followStreamItem.addActionListener(e -> showStreamTracker());
        
        // 添加威胁预测监听器
        threatPredictionItem.addActionListener(e -> showThreatPrediction());
        
        // 添加安全监控监听器
        securityMonitorItem.addActionListener(e -> showSecurityMonitor());

        analyzeMenu.add(protocolStatsItem);
        analyzeMenu.add(flowGraphItem);
        analyzeMenu.add(followStreamItem);
        analyzeMenu.addSeparator();
        analyzeMenu.add(threatPredictionItem);
        analyzeMenu.add(securityMonitorItem);
        // 帮助菜单
        JMenu helpMenu = new JMenu("帮助(H)");
        helpMenu.setMnemonic(KeyEvent.VK_H);

        JMenuItem aboutItem = new JMenuItem("关于Jshark");
        aboutItem.addActionListener(e -> showAboutDialog());

        helpMenu.add(aboutItem);

        // 添加所有菜单到菜单栏
        menuBar.add(fileMenu);
        menuBar.add(captureMenu);
        menuBar.add(analyzeMenu);
        menuBar.add(helpMenu);
        setJMenuBar(menuBar);
    }

    // 创建主内容面板（包含数据包列表）
    private void createMainPanel() {
        JPanel mainPanel = new JPanel(new BorderLayout());

        // 创建工具栏
        JToolBar toolBar = createToolBar();

        // 创建数据包列表
        JPanel packetListPanel = createPacketListPanel();

        // 创建详细信息面板
        JPanel detailPanel = createDetailPanel();

        // 创建分割面板
        JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, packetListPanel, detailPanel);
        splitPane.setDividerLocation(400); // 设置分割位置
        splitPane.setResizeWeight(0.7); // 设置调整权重

        // 添加到主面板
        mainPanel.add(toolBar, BorderLayout.NORTH);
        mainPanel.add(splitPane, BorderLayout.CENTER);

        // 添加状态栏
        statusLabel = new JLabel("就绪");
        statusLabel.setBorder(BorderFactory.createLoweredBevelBorder());
        mainPanel.add(statusLabel, BorderLayout.SOUTH);

        add(mainPanel);
    }

    // 创建工具栏
    private JToolBar createToolBar() {
        JToolBar toolBar = new JToolBar();
        toolBar.setFloatable(false);
        toolBar.setBorder(BorderFactory.createEmptyBorder(5, 10, 5, 10));

        // 开始捕获按钮
        JButton startButton = new JButton("开始捕获");
        startButton.setIcon(UIManager.getIcon("Tree.openIcon"));
        startButton.addActionListener(e -> startCapture());
        
        // 停止捕获按钮
        JButton stopButton = new JButton("停止捕获");
        stopButton.setIcon(UIManager.getIcon("Tree.closedIcon"));
        stopButton.addActionListener(e -> stopCapture());
        
        // 打开文件按钮
        JButton openButton = new JButton("打开文件");
        openButton.setIcon(UIManager.getIcon("FileView.directoryIcon"));
        openButton.addActionListener(e -> openCaptureFile());
        
        // 网络威胁预测按钮
        JButton threatButton = new JButton("威胁预测");
        threatButton.setIcon(UIManager.getIcon("FileView.computerIcon"));
        threatButton.addActionListener(e -> showThreatPrediction());
        
        // 清空列表按钮
        JButton clearButton = new JButton("清空列表");
        clearButton.addActionListener(e -> clearPacketList());

        toolBar.add(startButton);
        toolBar.add(stopButton);
        toolBar.addSeparator();
        toolBar.add(openButton);
        toolBar.add(threatButton);
        toolBar.addSeparator();
        toolBar.add(clearButton);

        return toolBar;
    }

    // 创建数据包列表面板
    private JPanel createPacketListPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // 创建搜索面板
        JPanel searchPanel = createSearchPanel();

        // 创建表头
        String[] columnNames = {
                "序号", "时间", "源地址:端口", "目的地址:端口", "协议", "长度", "信息"
        };

        // 创建表格模型
        tableModel = new DefaultTableModel(columnNames, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                // 所有单元格不可编辑
                return false;
            }
        };

        // 创建表格
        packetTable = new JTable(tableModel);

        // 设置表格属性
        packetTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        packetTable.setRowHeight(25); // 设置行高
        packetTable.setAutoCreateRowSorter(true); // 启用排序
        packetTable.setShowGrid(false); // 隐藏网格线
        packetTable.setIntercellSpacing(new Dimension(0, 0)); // 设置单元格间距

        // 设置列宽
        packetTable.getColumnModel().getColumn(0).setPreferredWidth(40);   // No.
        packetTable.getColumnModel().getColumn(1).setPreferredWidth(100);  // Time
        packetTable.getColumnModel().getColumn(2).setPreferredWidth(120);  // Source
        packetTable.getColumnModel().getColumn(3).setPreferredWidth(120);  // Destination
        packetTable.getColumnModel().getColumn(4).setPreferredWidth(70);   // Protocol
        packetTable.getColumnModel().getColumn(5).setPreferredWidth(60);   // Length
        packetTable.getColumnModel().getColumn(6).setPreferredWidth(300);  // Info

        // 添加选择监听器
        packetTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int selectedRow = packetTable.getSelectedRow();
                if (selectedRow != -1) {
                    showPacketDetails(selectedRow);
                }
            }
        });

        // 将表格放入滚动面板
        JScrollPane scrollPane = new JScrollPane(packetTable);
        scrollPane.setBorder(BorderFactory.createTitledBorder("数据包列表"));

        // 添加搜索面板和表格到主面板
        panel.add(searchPanel, BorderLayout.NORTH);
        panel.add(scrollPane, BorderLayout.CENTER);

        return panel;
    }

    // 创建详细信息面板
    private JPanel createDetailPanel() {
        JPanel panel = new JPanel(new BorderLayout());

        // 创建选项卡面板
        JTabbedPane tabbedPane = new JTabbedPane();
        
        // 协议分析选项卡
        detailArea = new JTextArea();
        detailArea.setEditable(false);
        detailArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        detailArea.setLineWrap(false);
        detailArea.setWrapStyleWord(false);
        JScrollPane protocolScrollPane = new JScrollPane(detailArea);
        tabbedPane.addTab("协议分析", protocolScrollPane);

        // 字节流选项卡
        JPanel byteStreamPanel = createByteStreamPanel();
        JScrollPane byteStreamScrollPane = new JScrollPane(byteStreamPanel);
        tabbedPane.addTab("字节流", byteStreamScrollPane);

        // 威胁检测选项卡
        threatArea = new JTextArea();
        threatArea.setEditable(false);
        threatArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        threatArea.setText("选择数据包后显示威胁检测信息...");
        JScrollPane threatScrollPane = new JScrollPane(threatArea);
        tabbedPane.addTab("威胁检测", threatScrollPane);

        // 添加工具栏
        JPanel toolbarPanel = createDetailToolbar();
        panel.add(toolbarPanel, BorderLayout.NORTH);
        panel.add(tabbedPane, BorderLayout.CENTER);

        return panel;
    }
    
    // 创建搜索面板
    private JPanel createSearchPanel() {
        JPanel searchPanel = new JPanel(new BorderLayout(10, 5));
        searchPanel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));

        // 创建搜索框和按钮 - 使用GridBagLayout实现自适应布局
        JPanel inputPanel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        
        // 搜索标签
        JLabel searchLabel = new JLabel("搜索:");
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.insets = new Insets(0, 0, 0, 5);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.NONE;
        inputPanel.add(searchLabel, gbc);
        
        // 搜索文本框 - 设置为可扩展
        JTextField searchField = new JTextField();
        searchField.setToolTipText("输入关键词进行模糊搜索，或使用格式：字段名:值（如：源地址:192.168.1.1）\n\n捕获过滤（BPF语法）：tcp, udp port 53, host 192.168.1.1\n显示过滤（Wireshark语法）：ip.src==192.168.1.1, tcp.port==80, http.request");
        gbc.gridx = 1;
        gbc.gridy = 0;
        gbc.weightx = 1.0; // 设置权重，使搜索框可以扩展
        gbc.insets = new Insets(0, 0, 0, 5);
        gbc.fill = GridBagConstraints.HORIZONTAL; // 水平填充
        inputPanel.add(searchField, gbc);
        
        // 搜索按钮
        JButton searchButton = new JButton("搜索");
        searchButton.setToolTipText("点击查看过滤语法说明");
        gbc.gridx = 2;
        gbc.gridy = 0;
        gbc.weightx = 0.0; // 按钮不扩展
        gbc.insets = new Insets(0, 0, 0, 5);
        gbc.fill = GridBagConstraints.NONE;
        inputPanel.add(searchButton, gbc);
        
        // 清除按钮
        JButton clearButton = new JButton("清除");
        gbc.gridx = 3;
        gbc.gridy = 0;
        gbc.weightx = 0.0;
        gbc.insets = new Insets(0, 0, 0, 0);
        gbc.fill = GridBagConstraints.NONE;
        inputPanel.add(clearButton, gbc);
        
        // 过滤类型选择按钮
        JButton filterHelpButton = new JButton("过滤说明");
        filterHelpButton.setToolTipText("查看捕获过滤和显示过滤语法说明");
        gbc.gridx = 4;
        gbc.gridy = 0;
        gbc.insets = new Insets(0, 5, 0, 0);
        inputPanel.add(filterHelpButton, gbc);
        
        // 搜索选项面板
        JPanel optionsPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 0));
        
        // 搜索模式选择
        JLabel modeLabel = new JLabel("搜索模式:");
        JRadioButton fuzzyMode = new JRadioButton("模糊搜索", true);
        JRadioButton exactMode = new JRadioButton("精确搜索");
        
        ButtonGroup modeGroup = new ButtonGroup();
        modeGroup.add(fuzzyMode);
        modeGroup.add(exactMode);
        
        // 过滤类型选择
        JLabel filterLabel = new JLabel("过滤类型:");
        JRadioButton displayFilterMode = new JRadioButton("显示过滤", true);
        JRadioButton captureFilterMode = new JRadioButton("捕获过滤");
        
        ButtonGroup filterGroup = new ButtonGroup();
        filterGroup.add(displayFilterMode);
        filterGroup.add(captureFilterMode);
        
        optionsPanel.add(modeLabel);
        optionsPanel.add(fuzzyMode);
        optionsPanel.add(exactMode);
        optionsPanel.add(new JLabel("    ")); // 添加间距
        optionsPanel.add(filterLabel);
        optionsPanel.add(displayFilterMode);
        optionsPanel.add(captureFilterMode);
        
        // 添加到搜索面板
        searchPanel.add(inputPanel, BorderLayout.NORTH);
        searchPanel.add(optionsPanel, BorderLayout.SOUTH);
        
        // 添加事件监听器
        searchButton.addActionListener(e -> performSearch(searchField.getText(), fuzzyMode.isSelected(), displayFilterMode.isSelected()));
        clearButton.addActionListener(e -> {
            searchField.setText("");
            clearSearch();
        });
        
        filterHelpButton.addActionListener(e -> showFilterHelpDialog());
        
        // 添加回车键搜索支持
        searchField.addActionListener(e -> performSearch(searchField.getText(), fuzzyMode.isSelected(), displayFilterMode.isSelected()));
        
        return searchPanel;
    }

    // 创建详细信息工具栏
    private JPanel createDetailToolbar() {
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        
        // 复制按钮
        JButton copyButton = new JButton("复制详细信息");
        copyButton.addActionListener(e -> copyPacketDetails());
        
        // 导出按钮
        JButton exportButton = new JButton("导出");
        exportButton.addActionListener(e -> exportPacketDetails());
        
        toolbar.add(copyButton);
        toolbar.add(exportButton);
        
        return toolbar;
    }
    
    // 执行搜索操作
    private void performSearch(String searchText, boolean isFuzzyMode, boolean isDisplayFilter) {
        if (searchText == null || searchText.trim().isEmpty()) {
            clearSearch();
            return;
        }
        
        searchText = searchText.trim();
        
        // 检查是否为过滤语法
        if (isDisplayFilter) {
            // 显示过滤（Wireshark语法）
            performDisplayFilter(searchText);
        } else if (searchText.contains(":")) {
            // 字段搜索（格式：字段名:值）
            String[] parts = searchText.split(":", 2);
            if (parts.length == 2) {
                String field = parts[0].trim();
                String value = parts[1].trim();
                if (!field.isEmpty() && !value.isEmpty()) {
                    performFieldSearch(field, value, isFuzzyMode);
                    return;
                }
            }
            // 如果格式不正确，进行模糊搜索
            performFuzzySearch(searchText, isFuzzyMode);
        } else {
            // 捕获过滤（BPF语法）或模糊搜索
            // 检查是否为BPF语法（包含常见过滤关键字）
            if (isBPFFilter(searchText)) {
                performCaptureFilter(searchText);
            } else {
                // 普通模糊搜索
                performFuzzySearch(searchText, isFuzzyMode);
            }
        }
    }
    
    // 检查是否为BPF过滤语法
    private boolean isBPFFilter(String text) {
        String lowerText = text.toLowerCase();
        // 检查是否包含BPF关键字
        return lowerText.contains("tcp") || lowerText.contains("udp") || 
               lowerText.contains("icmp") || lowerText.contains("arp") ||
               lowerText.contains("host") || lowerText.contains("src") || 
               lowerText.contains("dst") || lowerText.contains("net") ||
               lowerText.contains("port") || lowerText.contains("ether") ||
               lowerText.contains("and") || lowerText.contains("or") || 
               lowerText.contains("not");
    }
    
    // 执行字段搜索
    private void performFieldSearch(String field, String value, boolean isFuzzyMode) {
        if (packetProcessor == null) {
            return;
        }
        
        try {
            List<PacketInfo> allPackets = packetProcessor.getAllPackets();
            List<PacketInfo> filteredPackets = new ArrayList<>();
            
            for (PacketInfo packet : allPackets) {
                boolean match = false;
                
                switch (field.toLowerCase()) {
                    case "序号":
                    case "number":
                        match = matchesValue(String.valueOf(packet.getNumber()), value, isFuzzyMode);
                        break;
                    case "时间":
                    case "time":
                        match = matchesValue(packet.getTimeStr(), value, isFuzzyMode);
                        break;
                    case "源地址":
                    case "source":
                        match = matchesValue(packet.getSource(), value, isFuzzyMode);
                        break;
                    case "目标地址":
                    case "destination":
                        match = matchesValue(packet.getDestination(), value, isFuzzyMode);
                        break;
                    case "协议":
                    case "protocol":
                        match = matchesValue(packet.getProtocol(), value, isFuzzyMode);
                        break;
                    case "长度":
                    case "length":
                        match = matchesValue(String.valueOf(packet.getLength()), value, isFuzzyMode);
                        break;
                    case "信息":
                    case "info":
                        match = matchesValue(packet.getInfo(), value, isFuzzyMode);
                        break;
                    default:
                        // 如果字段名不匹配，则进行全局模糊搜索
                        match = matchesValue(packet.getSource(), value, isFuzzyMode) ||
                                matchesValue(packet.getDestination(), value, isFuzzyMode) ||
                                matchesValue(packet.getProtocol(), value, isFuzzyMode) ||
                                matchesValue(packet.getInfo(), value, isFuzzyMode);
                        break;
                }
                
                if (match) {
                    filteredPackets.add(packet);
                }
            }
            
            updateTableWithFilteredPackets(filteredPackets);
            
        } catch (SQLException e) {
            JOptionPane.showMessageDialog(this, "搜索时发生数据库错误: " + e.getMessage(), 
                    "搜索错误", JOptionPane.ERROR_MESSAGE);
        }
    }
    
    // 执行模糊搜索
    private void performFuzzySearch(String searchText, boolean isFuzzyMode) {
        if (packetProcessor == null) {
            return;
        }
        
        try {
            List<PacketInfo> allPackets = packetProcessor.getAllPackets();
            List<PacketInfo> filteredPackets = new ArrayList<>();
            
            for (PacketInfo packet : allPackets) {
                boolean match = matchesValue(packet.getSource(), searchText, isFuzzyMode) ||
                               matchesValue(packet.getDestination(), searchText, isFuzzyMode) ||
                               matchesValue(packet.getProtocol(), searchText, isFuzzyMode) ||
                               matchesValue(packet.getInfo(), searchText, isFuzzyMode) ||
                               matchesValue(String.valueOf(packet.getNumber()), searchText, isFuzzyMode) ||
                               matchesValue(packet.getTimeStr(), searchText, isFuzzyMode) ||
                               matchesValue(String.valueOf(packet.getLength()), searchText, isFuzzyMode);
                
                if (match) {
                    filteredPackets.add(packet);
                }
            }
            
            updateTableWithFilteredPackets(filteredPackets);
            
        } catch (SQLException e) {
            JOptionPane.showMessageDialog(this, "搜索时发生数据库错误: " + e.getMessage(), 
                    "搜索错误", JOptionPane.ERROR_MESSAGE);
        }
    }
    
    // 检查值是否匹配搜索条件
    private boolean matchesValue(String fieldValue, String searchValue, boolean isFuzzyMode) {
        if (fieldValue == null || searchValue == null) {
            return false;
        }
        
        if (isFuzzyMode) {
            // 模糊搜索：不区分大小写，包含匹配
            return fieldValue.toLowerCase().contains(searchValue.toLowerCase());
        } else {
            // 精确搜索：区分大小写，完全匹配
            return fieldValue.equals(searchValue);
        }
    }
    
    // 更新表格显示过滤后的数据包
    private void updateTableWithFilteredPackets(List<PacketInfo> filteredPackets) {
        // 清除当前表格数据
        tableModel.setRowCount(0);
        
        // 添加过滤后的数据包到表格
        for (PacketInfo packet : filteredPackets) {
            tableModel.addRow(new Object[]{
                packet.getNumber(),
                packet.getTimeStr(),
                packet.getSource(),
                packet.getDestination(),
                packet.getProtocol(),
                packet.getLength(),
                packet.getInfo()
            });
        }
        
        // 更新状态栏显示搜索结果
        statusLabel.setText("搜索完成 - 找到 " + filteredPackets.size() + " 个匹配的数据包");
    }
    
    // 清除搜索，显示所有数据包
    private void clearSearch() {
        if (packetProcessor == null) {
            return;
        }
        
        try {
            List<PacketInfo> allPackets = packetProcessor.getAllPackets();
            updateTableWithFilteredPackets(allPackets);
            statusLabel.setText("就绪 - 共 " + allPackets.size() + " 个数据包");
        } catch (SQLException e) {
            JOptionPane.showMessageDialog(this, "清除搜索时发生数据库错误: " + e.getMessage(), 
                    "错误", JOptionPane.ERROR_MESSAGE);
        }
    }
    
    // 显示过滤帮助对话框
    private void showFilterHelpDialog() {
        JTextArea helpTextArea = new JTextArea();
        helpTextArea.setEditable(false);
        // 使用支持中文的字体
        helpTextArea.setFont(new Font("微软雅黑", Font.PLAIN, 12));
        helpTextArea.setText(getFilterHelpText());
        
        JScrollPane scrollPane = new JScrollPane(helpTextArea);
        scrollPane.setPreferredSize(new Dimension(800, 600));
        
        JOptionPane.showMessageDialog(this, scrollPane, "过滤语法说明", JOptionPane.INFORMATION_MESSAGE);
    }
    
    // 获取过滤帮助文本
    private String getFilterHelpText() {
        return "过滤语法说明\n" +
               "========================================\n\n" +
               "捕获过滤（BPF语法） - 用于抓包时筛选\n" +
               "========================================\n\n" +
               "【协议筛选】\n" +
               "• tcp/udp/icmp/arp - 直接指定协议，捕获该协议的所有包\n" +
               "  示例: tcp（只抓TCP包）\n\n" +
               "【IP地址过滤】\n" +
               "• host - 匹配与某个IP通信的所有包\n" +
               "  示例: host 192.168.1.1\n" +
               "• src/dst - 限定源/目的IP\n" +
               "  示例: src host 192.168.1.1（源IP为该地址）\n" +
               "• net - 匹配某个网段（支持CIDR）\n" +
               "  示例: dst net 10.0.0.0/24（目的在该网段）\n\n" +
               "【端口过滤】\n" +
               "• port - 匹配单个端口（需结合协议）\n" +
               "  示例: udp port 53（UDP 53端口）\n" +
               "• portrange - 匹配端口范围\n" +
               "  示例: tcp portrange 1-1024（TCP 1-1024端口）\n\n" +
               "【MAC地址过滤】\n" +
               "• ether host - 匹配与某个MAC通信的包\n" +
               "  示例: ether host 00:11:22:33:44:55\n" +
               "• ether src/ether dst - 限定源/目的MAC\n" +
               "  示例: ether src 00:11:22:33:44:55\n\n" +
               "【逻辑运算】\n" +
               "• and/or/not - 组合条件（且/或/非）\n" +
               "  示例: tcp and port 80（TCP且端口80）\n\n" +
               "显示过滤（Wireshark语法） - 用于已捕获包的筛选\n" +
               "================================================\n\n" +
               "【协议筛选】\n" +
               "• ip/tcp/udp/http/dns/icmp/arp/tls/ftp - 显示该协议的所有包\n" +
               "  示例: dns（显示所有DNS包）\n\n" +
               "【IP相关】\n" +
               "• ip.src/ip.dst - 源/目的IP地址\n" +
               "  示例: ip.src == 192.168.1.1\n" +
               "• ip.addr - 源或目的IP（包含两者）\n" +
               "  示例: ip.addr == 192.168.1.1\n" +
               "• ip.version - IP版本（4或6）\n" +
               "  示例: ip.version == 6（只显示IPv6包）\n\n" +
               "【TCP相关】\n" +
               "• tcp.srcport/tcp.dstport - 源/目的TCP端口\n" +
               "  示例: tcp.dstport == 443（目的HTTPS端口）\n" +
               "• tcp.port - TCP源或目的端口\n" +
               "  示例: tcp.port == 80\n" +
               "• tcp.flags - TCP标志位（syn/ack/rst等）\n" +
               "  示例: tcp.flags.syn == 1（SYN包）\n\n" +
               "【UDP相关】\n" +
               "• udp.srcport/udp.dstport - 源/目的UDP端口\n" +
               "  示例: udp.srcport == 68（DHCP客户端端口）\n" +
               "• udp.port - UDP源或目的端口\n" +
               "  示例: udp.port == 53（DNS端口）\n\n" +
               "【HTTP相关】\n" +
               "• http.request - HTTP请求包\n" +
               "  示例: http.request（所有HTTP请求）\n" +
               "• http.response - HTTP响应包\n" +
               "  示例: http.response\n" +
               "• http.request.method - HTTP请求方法（GET/POST等）\n" +
               "  示例: http.request.method == \"POST\"\n" +
               "• http.response.code - HTTP响应状态码（200/404等）\n" +
               "  示例: http.response.code == 404\n" +
               "• http.host - HTTP请求的域名\n" +
               "  示例: http.host contains \"baidu.com\"\n\n" +
               "【DNS相关】\n" +
               "• dns.qry.name - DNS查询的域名\n" +
               "  示例: dns.qry.name == \"www.google.com\"\n" +
               "• dns.resp.name - DNS响应的域名\n" +
               "  示例: dns.resp.name contains \"cn\"\n" +
               "• dns.flags.response - DNS响应包（1为响应，0为请求）\n" +
               "  示例: dns.flags.response == 1\n\n" +
               "【逻辑运算】\n" +
               "• and/or/not - 组合条件\n" +
               "  示例: ip.src == 192.168.1.1 and tcp.port == 80\n\n" +
               "【比较运算】\n" +
               "• ==/!=/</>/>=/<= - 等于/不等于/小于/大于/大于等于/小于等于\n" +
               "  示例: tcp.port > 1024\n\n" +
               "【包含关系】\n" +
               "• contains - 字段包含指定字符串/值\n" +
               "  示例: http.request.uri contains \"login\"\n" +
               "• in - 匹配集合中的值\n" +
               "  示例: tcp.port in {80, 443, 8080}\n\n" +
               "使用说明：\n" +
               "1. 捕获过滤：在抓包时使用，语法简洁，无需双等号\n" +
               "2. 显示过滤：对已捕获的数据包进行筛选，支持更丰富的字段过滤\n" +
               "3. 示例：\n" +
               "   • 捕获过滤：tcp and port 80\n" +
               "   • 显示过滤：ip.src==192.168.1.1 and tcp.port==80\n" +
               "   • 显示过滤：http.request.method==\"GET\"\n";
    }
    
    // 执行显示过滤（Wireshark语法）
    private void performDisplayFilter(String filterText) {
        if (packetProcessor == null) {
            return;
        }
        
        try {
            List<PacketInfo> allPackets = packetProcessor.getAllPackets();
            List<PacketInfo> filteredPackets = new ArrayList<>();
            
            for (PacketInfo packet : allPackets) {
                if (matchesDisplayFilter(packet, filterText)) {
                    filteredPackets.add(packet);
                }
            }
            
            updateTableWithFilteredPackets(filteredPackets);
            statusLabel.setText("显示过滤完成 - 找到 " + filteredPackets.size() + " 个匹配的数据包");
            
        } catch (SQLException e) {
            JOptionPane.showMessageDialog(this, "显示过滤时发生数据库错误: " + e.getMessage(), 
                    "过滤错误", JOptionPane.ERROR_MESSAGE);
        }
    }
    
    // 执行捕获过滤（BPF语法）
    private void performCaptureFilter(String filterText) {
        if (packetProcessor == null) {
            return;
        }
        
        try {
            List<PacketInfo> allPackets = packetProcessor.getAllPackets();
            List<PacketInfo> filteredPackets = new ArrayList<>();
            
            for (PacketInfo packet : allPackets) {
                if (matchesCaptureFilter(packet, filterText)) {
                    filteredPackets.add(packet);
                }
            }
            
            updateTableWithFilteredPackets(filteredPackets);
            statusLabel.setText("捕获过滤完成 - 找到 " + filteredPackets.size() + " 个匹配的数据包");
            
        } catch (SQLException e) {
            JOptionPane.showMessageDialog(this, "捕获过滤时发生数据库错误: " + e.getMessage(), 
                    "过滤错误", JOptionPane.ERROR_MESSAGE);
        }
    }
    
    // 检查数据包是否匹配显示过滤条件
    private boolean matchesDisplayFilter(PacketInfo packet, String filterText) {
        if (filterText == null || filterText.trim().isEmpty()) {
            return true;
        }
        
        String filter = filterText.trim().toLowerCase();
        
        // 基本协议过滤
        if (filter.equals("tcp") && packet.getProtocol().toLowerCase().contains("tcp")) {
            return true;
        }
        if (filter.equals("udp") && packet.getProtocol().toLowerCase().contains("udp")) {
            return true;
        }
        if (filter.equals("icmp") && packet.getProtocol().toLowerCase().contains("icmp")) {
            return true;
        }
        if (filter.equals("arp") && packet.getProtocol().toLowerCase().contains("arp")) {
            return true;
        }
        if (filter.equals("dns") && packet.getProtocol().toLowerCase().contains("dns")) {
            return true;
        }
        if (filter.equals("http") && packet.getProtocol().toLowerCase().contains("http")) {
            return true;
        }
        if (filter.equals("https") && packet.getProtocol().toLowerCase().contains("https")) {
            return true;
        }
        if (filter.equals("tls") && packet.getProtocol().toLowerCase().contains("tls")) {
            return true;
        }
        
        // IP地址过滤 - 支持多种格式
        if (filter.startsWith("ip.src==") || filter.startsWith("ip.src host==") || filter.startsWith("ip.src ==")) {
            String ip = filter.substring(filter.indexOf("==") + 2).trim();
            return packet.getSource().equals(ip);
        }
        if (filter.startsWith("ip.dst==") || filter.startsWith("ip.dst host==") || filter.startsWith("ip.dst ==")) {
            String ip = filter.substring(filter.indexOf("==") + 2).trim();
            return packet.getDestination().equals(ip);
        }
        if (filter.startsWith("ip.addr==") || filter.startsWith("ip.host==") || filter.startsWith("ip.addr ==")) {
            String ip = filter.substring(filter.indexOf("==") + 2).trim();
            return packet.getSource().equals(ip) || packet.getDestination().equals(ip);
        }
        
        // 端口过滤 - 支持多种格式
        if (filter.startsWith("tcp.port==") || filter.startsWith("tcp.port eq") || filter.startsWith("tcp.port ==")) {
            String portStr = filter.substring(filter.indexOf("==") + 2).trim();
            try {
                int port = Integer.parseInt(portStr);
                return matchesPort(packet, port);
            } catch (NumberFormatException e) {
                return false;
            }
        }
        if (filter.startsWith("tcp.srcport==") || filter.startsWith("tcp.srcport eq") || filter.startsWith("tcp.srcport ==")) {
            String portStr = filter.substring(filter.indexOf("==") + 2).trim();
            try {
                int port = Integer.parseInt(portStr);
                return matchesSourcePort(packet, port);
            } catch (NumberFormatException e) {
                return false;
            }
        }
        if (filter.startsWith("tcp.dstport==") || filter.startsWith("tcp.dstport eq") || filter.startsWith("tcp.dstport ==")) {
            String portStr = filter.substring(filter.indexOf("==") + 2).trim();
            try {
                int port = Integer.parseInt(portStr);
                return matchesDestinationPort(packet, port);
            } catch (NumberFormatException e) {
                return false;
            }
        }
        
        // HTTP相关过滤
        if (filter.equals("http.request")) {
            return packet.getInfo().toLowerCase().contains("http") && 
                   (packet.getInfo().toLowerCase().contains("get") || 
                    packet.getInfo().toLowerCase().contains("post") ||
                    packet.getInfo().toLowerCase().contains("put") ||
                    packet.getInfo().toLowerCase().contains("delete"));
        }
        if (filter.equals("http.response")) {
            return packet.getInfo().toLowerCase().contains("http") && 
                   packet.getInfo().toLowerCase().contains("response");
        }
        
        // DNS相关过滤
        if (filter.startsWith("dns.qry.name==") || filter.startsWith("dns.qry.name ==")) {
            String domain = filter.substring(filter.indexOf("==") + 2).trim();
            return packet.getQueryDomain() != null && packet.getQueryDomain().toLowerCase().equals(domain.toLowerCase());
        }
        if (filter.startsWith("dns.resp.name==") || filter.startsWith("dns.resp.name ==")) {
            String domain = filter.substring(filter.indexOf("==") + 2).trim();
            return packet.getResponseDomain() != null && packet.getResponseDomain().toLowerCase().equals(domain.toLowerCase());
        }
        if (filter.startsWith("dns.qry.name contains") || filter.startsWith("dns.resp.name contains")) {
            String domain = filter.substring(filter.indexOf("contains") + 8).trim();
            return (packet.getQueryDomain() != null && packet.getQueryDomain().toLowerCase().contains(domain.toLowerCase())) ||
                   (packet.getResponseDomain() != null && packet.getResponseDomain().toLowerCase().contains(domain.toLowerCase()));
        }
        if (filter.startsWith("dns.domain==") || filter.startsWith("dns.domain ==")) {
            String domain = filter.substring(filter.indexOf("==") + 2).trim();
            return packet.getDomainName() != null && packet.getDomainName().toLowerCase().equals(domain.toLowerCase());
        }
        if (filter.startsWith("dns.domain contains")) {
            String domain = filter.substring(filter.indexOf("contains") + 8).trim();
            return packet.getDomainName() != null && packet.getDomainName().toLowerCase().contains(domain.toLowerCase());
        }
        
        // HTTP域名过滤
        if (filter.startsWith("http.host==") || filter.startsWith("http.host ==")) {
            String host = filter.substring(filter.indexOf("==") + 2).trim();
            return packet.getHostHeader() != null && packet.getHostHeader().toLowerCase().equals(host.toLowerCase());
        }
        if (filter.startsWith("http.host contains")) {
            String host = filter.substring(filter.indexOf("contains") + 8).trim();
            return packet.getHostHeader() != null && packet.getHostHeader().toLowerCase().contains(host.toLowerCase());
        }
        
        // 逻辑运算支持
        if (filter.contains(" and ")) {
            String[] parts = filter.split(" and ");
            boolean match = true;
            for (String part : parts) {
                if (!matchesDisplayFilter(packet, part.trim())) {
                    match = false;
                    break;
                }
            }
            return match;
        }
        if (filter.contains(" or ")) {
            String[] parts = filter.split(" or ");
            for (String part : parts) {
                if (matchesDisplayFilter(packet, part.trim())) {
                    return true;
                }
            }
            return false;
        }
        
        // 默认使用包含匹配
        return packet.getSource().toLowerCase().contains(filter) ||
               packet.getDestination().toLowerCase().contains(filter) ||
               packet.getProtocol().toLowerCase().contains(filter) ||
               packet.getInfo().toLowerCase().contains(filter);
    }
    
    // 检查数据包是否匹配捕获过滤条件
    private boolean matchesCaptureFilter(PacketInfo packet, String filterText) {
        if (filterText == null || filterText.trim().isEmpty()) {
            return true;
        }
        
        String filter = filterText.trim().toLowerCase();
        
        // 基本协议过滤
        if (filter.equals("tcp") && packet.getProtocol().toLowerCase().contains("tcp")) {
            return true;
        }
        if (filter.equals("udp") && packet.getProtocol().toLowerCase().contains("udp")) {
            return true;
        }
        if (filter.equals("icmp") && packet.getProtocol().toLowerCase().contains("icmp")) {
            return true;
        }
        if (filter.equals("arp") && packet.getProtocol().toLowerCase().contains("arp")) {
            return true;
        }
        
        // IP地址过滤
        if (filter.startsWith("host")) {
            String ip = filter.substring(4).trim();
            return packet.getSource().equals(ip) || packet.getDestination().equals(ip);
        }
        if (filter.startsWith("src host")) {
            String ip = filter.substring(8).trim();
            return packet.getSource().equals(ip);
        }
        if (filter.startsWith("dst host")) {
            String ip = filter.substring(8).trim();
            return packet.getDestination().equals(ip);
        }
        
        // 端口过滤
        if (filter.startsWith("port")) {
            String portStr = filter.substring(4).trim();
            try {
                int port = Integer.parseInt(portStr);
                return matchesPort(packet, port);
            } catch (NumberFormatException e) {
                return false;
            }
        }
        if (filter.startsWith("tcp port")) {
            String portStr = filter.substring(8).trim();
            try {
                int port = Integer.parseInt(portStr);
                return packet.getProtocol().toLowerCase().contains("tcp") && matchesPort(packet, port);
            } catch (NumberFormatException e) {
                return false;
            }
        }
        if (filter.startsWith("udp port")) {
            String portStr = filter.substring(8).trim();
            try {
                int port = Integer.parseInt(portStr);
                return packet.getProtocol().toLowerCase().contains("udp") && matchesPort(packet, port);
            } catch (NumberFormatException e) {
                return false;
            }
        }
        
        // 逻辑运算支持
        if (filter.contains(" and ")) {
            String[] parts = filter.split(" and ");
            boolean match = true;
            for (String part : parts) {
                if (!matchesCaptureFilter(packet, part.trim())) {
                    match = false;
                    break;
                }
            }
            return match;
        }
        if (filter.contains(" or ")) {
            String[] parts = filter.split(" or ");
            for (String part : parts) {
                if (matchesCaptureFilter(packet, part.trim())) {
                    return true;
                }
            }
            return false;
        }
        if (filter.startsWith("not ")) {
            String subFilter = filter.substring(4).trim();
            return !matchesCaptureFilter(packet, subFilter);
        }
        
        // 默认使用包含匹配
        return packet.getSource().toLowerCase().contains(filter) ||
               packet.getDestination().toLowerCase().contains(filter) ||
               packet.getProtocol().toLowerCase().contains(filter) ||
               packet.getInfo().toLowerCase().contains(filter);
    }
    
    // 检查数据包是否匹配指定端口
    private boolean matchesPort(PacketInfo packet, int port) {
        // 从信息字段中提取端口信息
        String info = packet.getInfo().toLowerCase();
        return info.contains("port " + port) || 
               info.contains(":" + port) ||
               info.contains(" " + port + " ") ||
               info.contains(port + " →") ||
               info.contains("→ " + port);
    }
    
    // 检查数据包是否匹配源端口
    private boolean matchesSourcePort(PacketInfo packet, int port) {
        // 从信息字段中提取源端口信息
        String info = packet.getInfo().toLowerCase();
        return info.contains("src port " + port) || 
               info.contains("source port " + port);
    }
    
    // 检查数据包是否匹配目的端口
    private boolean matchesDestinationPort(PacketInfo packet, int port) {
        // 从信息字段中提取目的端口信息
        String info = packet.getInfo().toLowerCase();
        return info.contains("dst port " + port) || 
               info.contains("destination port " + port);
    }

    // 创建字节流图面板
    private JPanel createByteStreamPanel() {
        JPanel panel = new JPanel();
        panel.setLayout(new BorderLayout());
        
        // 添加一个文本区域用于显示简单的字节流表示
        this.byteStreamArea = new JTextArea();
        this.byteStreamArea.setEditable(false);
        this.byteStreamArea.setFont(new Font("Monospaced", Font.PLAIN, 14));
        this.byteStreamArea.setText("选择一个数据包查看字节流...");
        
        // 创建自定义滚动面板并优化滚动速度
        JScrollPane scrollPane = new JScrollPane(this.byteStreamArea);
        
        // 获取垂直滚动条并调整滚动速度
        JScrollBar verticalScrollBar = scrollPane.getVerticalScrollBar();
        verticalScrollBar.setUnitIncrement(16); // 增加单位滚动量，使滚动更快
        verticalScrollBar.setBlockIncrement(128); // 增加块滚动量
        
        // 获取水平滚动条并调整滚动速度
        JScrollBar horizontalScrollBar = scrollPane.getHorizontalScrollBar();
        horizontalScrollBar.setUnitIncrement(16);
        horizontalScrollBar.setBlockIncrement(128);
        
        // 启用平滑滚动
        scrollPane.getViewport().setScrollMode(JViewport.SIMPLE_SCROLL_MODE);
        
        panel.add(scrollPane, BorderLayout.CENTER);
        
        return panel;
    }

    // 添加示例数据
    private void addSampleData() {
        // 添加示例数据包
        addPacket(1, "0.000000", "192.168.1.100:443", "192.168.1.1:55322", "TCP", 64, "443 → 55322 [SYN] Seq=0 Win=65535");
        addPacket(2, "0.001234", "192.168.1.1:55322", "192.168.1.100:443", "TCP", 60, "55322 → 443 [SYN, ACK] Seq=0 Ack=1 Win=65535");
        addPacket(3, "0.002567", "192.168.1.100:443", "192.168.1.1:55322", "TCP", 54, "443 → 55322 [ACK] Seq=1 Ack=1 Win=65535");
        addPacket(4, "0.005432", "192.168.1.100:5353", "8.8.8.8:53", "DNS", 78, "Standard query A www.example.com");
        addPacket(5, "0.007890", "8.8.8.8:53", "192.168.1.100:5353", "DNS", 94, "Standard query response A 93.184.216.34");
        addPacket(6, "0.012345", "192.168.1.100:49152", "192.168.1.1:443", "TLSv1.2", 125, "Client Hello");
        addPacket(7, "0.015678", "192.168.1.1:443", "192.168.1.100:49152", "TLSv1.2", 89, "Server Hello");
    }

    private void addPacket(int number, String time, String source, String destination,
                           String protocol, int length, String info) {
        tableModel.addRow(new Object[]{number, time, source, destination, protocol, length, info});
    }

    private void showPacketDetails(int packetIndex) {
        if (packetProcessor == null || detailArea == null || byteStreamArea == null) {
            return;
        }
        
        try {
            // 获取实际的包号（表格的行号可能与数据库中的包号不同）
            int rowIndex = packetTable.convertRowIndexToModel(packetIndex);
            int packetNumber = (int) tableModel.getValueAt(rowIndex, 0);
            
            // 从数据库获取数据包详细信息
            PacketInfo packetInfo = packetProcessor.getPacketById(packetNumber);
            
            if (packetInfo != null) {
                detailArea.setText(packetInfo.getDetails());
                detailArea.setCaretPosition(0); // 滚动到顶部
                
                // 生成并显示字节流表示
                generateAndDisplayByteStream(packetInfo);
                
                // 更新威胁检测信息
                updateThreatDetectionInfo(packetInfo);
            } else {
                detailArea.setText("无法获取数据包详细信息");
                byteStreamArea.setText("无法获取数据包字节流");
            }
        } catch (SQLException e) {
            detailArea.setText("数据库查询错误: " + e.getMessage());
            byteStreamArea.setText("数据库查询错误: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    // 更新威胁检测信息
    private void updateThreatDetectionInfo(PacketInfo packetInfo) {
        if (threatArea == null) {
            return;
        }
        
        // 这里可以集成威胁检测引擎的分析结果
        StringBuilder threatInfo = new StringBuilder();
        threatInfo.append("=== 威胁检测分析 ===\n\n");
        threatInfo.append("数据包基本信息:\n");
        threatInfo.append("• 协议类型: ").append(packetInfo.getProtocol()).append("\n");
        threatInfo.append("• 数据包长度: ").append(packetInfo.getLength()).append(" 字节\n");
        threatInfo.append("• 源地址: ").append(packetInfo.getSource()).append("\n");
        threatInfo.append("• 目标地址: ").append(packetInfo.getDestination()).append("\n\n");
        
        threatInfo.append("威胁评估:\n");
        threatInfo.append("• 风险评估: 低风险\n");
        threatInfo.append("• 可疑行为: 未检测到可疑行为\n");
        threatInfo.append("• 建议: 正常通信数据包\n\n");
        
        threatInfo.append("检测详情:\n");
        threatInfo.append("• 协议分析: 正常\n");
        threatInfo.append("• 数据模式: 正常\n");
        threatInfo.append("• 流量特征: 正常\n");
        
        // 这里可以调用威胁检测引擎获取实际的分析结果
        // threatInfo.append(ThreatDetectionEngine.analyzePacket(packetInfo));
        
        // 更新威胁检测选项卡内容
        threatArea.setText(threatInfo.toString());
        threatArea.setCaretPosition(0); // 滚动到顶部
    }
    
    // 复制数据包详细信息
    private void copyPacketDetails() {
        String details = detailArea.getText();
        if (!details.isEmpty()) {
            StringSelection stringSelection = new StringSelection(details);
            Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
            clipboard.setContents(stringSelection, null);
            JOptionPane.showMessageDialog(this, "数据包详细信息已复制到剪贴板", "复制成功", JOptionPane.INFORMATION_MESSAGE);
        }
    }
    

    
    // 导出数据包详细信息
    private void exportPacketDetails() {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("导出数据包详细信息");
        fileChooser.setFileFilter(new FileNameExtensionFilter("文本文件 (*.txt)", "txt"));
        fileChooser.setSelectedFile(new File("packet_details.txt"));
        
        int userSelection = fileChooser.showSaveDialog(this);
        if (userSelection == JFileChooser.APPROVE_OPTION) {
            File fileToSave = fileChooser.getSelectedFile();
            try (PrintWriter writer = new PrintWriter(new FileWriter(fileToSave))) {
                writer.write(detailArea.getText());
                JOptionPane.showMessageDialog(this, "数据包详细信息已导出到: " + fileToSave.getAbsolutePath(), "导出成功", JOptionPane.INFORMATION_MESSAGE);
            } catch (IOException e) {
                JOptionPane.showMessageDialog(this, "导出失败: " + e.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
            }
        }
    }
    
    // 生成并显示字节流表示
    private void generateAndDisplayByteStream(PacketInfo packetInfo) {
        StringBuilder byteStream = new StringBuilder();
        
        // 添加头部信息
        byteStream.append("数据包 #").append(packetInfo.getNumber()).append("\n");
        byteStream.append("长度: ").append(packetInfo.getLength()).append(" 字节\n\n");
        
        // 添加ASCII表格头部
        byteStream.append("偏移量  0 1 2 3 4 5 6 7 8 9 A B C D E F  0123456789ABCDEF\n");
        byteStream.append("-------- -------------------------------- --------\n");
        
        // 获取数据包的原始字节数据
        byte[] rawData = packetInfo.getRawData();
        int length = (rawData != null) ? Math.min(rawData.length, 1024) : 0; // 限制显示长度
        
        for (int i = 0; i < length; i += 16) {
            // 添加偏移量
            byteStream.append(String.format("%08X  ", i));
            
            // 添加十六进制表示
            StringBuilder hexLine = new StringBuilder();
            StringBuilder asciiLine = new StringBuilder();
            
            for (int j = 0; j < 16; j++) {
                if (i + j < length && rawData != null) {
                    // 使用实际的数据包字节
                    int actualByte = rawData[i + j] & 0xFF; // 转换为无符号字节
                    hexLine.append(String.format("%02X ", actualByte));
                    
                    // 添加ASCII表示
                    char c = (actualByte >= 32 && actualByte <= 126) ? (char)actualByte : '.';
                    asciiLine.append(c);
                } else {
                    hexLine.append("   ");
                    asciiLine.append(" ");
                }
            }
            
            byteStream.append(hexLine.toString()).append(" ");
            byteStream.append(asciiLine.toString()).append("\n");
        }
        
        // 更新字节流区域
        byteStreamArea.setText(byteStream.toString());
        byteStreamArea.setCaretPosition(0); // 滚动到顶部
    }
    
    // 保存抓包数据到SQLite数据库
    private void saveToDatabase() {
        if (packetProcessor == null) {
            JOptionPane.showMessageDialog(this, "请先打开或捕获数据包", 
                    "提示", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        
        try {
            // 检查是否有数据包
            List<PacketInfo> packets = packetProcessor.getAllPackets();
            if (packets.isEmpty()) {
                JOptionPane.showMessageDialog(this, "没有数据包可以保存", 
                        "提示", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            
            // 显示进度对话框
            JDialog progressDialog = new JDialog(this, "正在保存数据", true);
            JLabel progressLabel = new JLabel("正在保存数据包到SQLite数据库 (cache.db)...");
            JProgressBar progressBar = new JProgressBar();
            progressBar.setIndeterminate(true);
            
            JPanel panel = new JPanel(new BorderLayout(10, 10));
            panel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
            panel.add(progressLabel, BorderLayout.NORTH);
            panel.add(progressBar, BorderLayout.CENTER);
            
            progressDialog.add(panel);
            progressDialog.pack();
            progressDialog.setLocationRelativeTo(this);
            
            // 在新线程中保存到数据库
            Thread saveThread = new Thread(() -> {
                try {
                    // 保存数据包到SQLite数据库
                    packetProcessor.savePacketsToDatabase();
                    
                    SwingUtilities.invokeLater(() -> {
                        progressDialog.dispose();
                        
                        // 显示数据库文件信息
                        File dbFile = new File("cache.db");
                        String message = "成功保存数据包到SQLite数据库！\n\n";
                        message += "数据库文件: " + dbFile.getAbsolutePath() + "\n";
                        message += "数据包数量: " + packets.size() + " 个\n";
                        message += "文件大小: " + dbFile.length() + " 字节";
                        
                        JOptionPane.showMessageDialog(this, message,
                                "保存成功", JOptionPane.INFORMATION_MESSAGE);
                    });
                } catch (Exception e) {
                    SwingUtilities.invokeLater(() -> {
                        progressDialog.dispose();
                        JOptionPane.showMessageDialog(this, 
                                "保存到数据库失败: " + e.getMessage(),
                                "错误", JOptionPane.ERROR_MESSAGE);
                        e.printStackTrace();
                    });
                }
            });
            
            saveThread.start();
            progressDialog.setVisible(true);
            
        } catch (SQLException e) {
            JOptionPane.showMessageDialog(this, "数据库查询失败: " + e.getMessage(), 
                    "错误", JOptionPane.ERROR_MESSAGE);
            e.printStackTrace();
        }
    }
    
    // 读取数据库文件
    private void loadFromDatabase() {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("选择数据库文件");
        
        // 添加文件过滤器
        fileChooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
                "SQLite数据库文件 (*.db, *.sqlite, *.sqlite3)", "db", "sqlite", "sqlite3"));
        
        int result = fileChooser.showOpenDialog(this);
        if (result == JFileChooser.APPROVE_OPTION) {
            File selectedFile = fileChooser.getSelectedFile();
            
            // 显示进度对话框
            JDialog progressDialog = new JDialog(this, "正在加载数据库", true);
            JLabel progressLabel = new JLabel("正在从数据库文件加载数据包...");
            JProgressBar progressBar = new JProgressBar();
            progressBar.setIndeterminate(true);
            
            JPanel panel = new JPanel(new BorderLayout(10, 10));
            panel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
            panel.add(progressLabel, BorderLayout.NORTH);
            panel.add(progressBar, BorderLayout.CENTER);
            
            progressDialog.add(panel);
            progressDialog.pack();
            progressDialog.setLocationRelativeTo(this);
            
            // 在新线程中加载数据库
            Thread loadThread = new Thread(() -> {
                try {
                    // 清除当前表格数据
                    SwingUtilities.invokeLater(() -> tableModel.setRowCount(0));
                    
                    // 从数据库文件加载数据包
                    packetProcessor.loadPacketsFromDatabase(selectedFile.getAbsolutePath());
                    
                    // 加载数据包到表格
                    List<PacketInfo> packets = packetProcessor.getAllPackets();
                    SwingUtilities.invokeLater(() -> {
                        for (PacketInfo packet : packets) {
                            tableModel.addRow(new Object[]{
                                    packet.getNumber(),
                                    packet.getTimeStr(),
                                    packet.getSource(),
                                    packet.getDestination(),
                                    packet.getProtocol(),
                                    packet.getLength(),
                                    packet.getInfo()
                            });
                        }
                        progressDialog.dispose();
                        // 更新状态栏显示数据包数量
                        statusLabel.setText("就绪 - 共 " + packets.size() + " 个数据包");
                        JOptionPane.showMessageDialog(this, 
                                "成功从数据库文件加载 " + packets.size() + " 个数据包",
                                "成功", JOptionPane.INFORMATION_MESSAGE);
                    });
                } catch (Exception e) {
                    SwingUtilities.invokeLater(() -> {
                        progressDialog.dispose();
                        JOptionPane.showMessageDialog(this, 
                                "加载数据库文件失败: " + e.getMessage(),
                                "错误", JOptionPane.ERROR_MESSAGE);
                        e.printStackTrace();
                    });
                }
            });
            
            loadThread.start();
            progressDialog.setVisible(true);
        }
    }
    
    // 打开抓包文件
    private void openCaptureFile() {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("打开抓包文件");
        
        // 添加文件过滤器
        fileChooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
                "网络抓包文件 (*.pcap, *.cap, *.pcapng)", "pcap", "cap", "pcapng"));
        
        int result = fileChooser.showOpenDialog(this);
        if (result == JFileChooser.APPROVE_OPTION) {
            File selectedFile = fileChooser.getSelectedFile();
            
            // 显示进度对话框
            JDialog progressDialog = new JDialog(this, "正在解析文件", true);
            JLabel progressLabel = new JLabel("正在解析 " + selectedFile.getName() + "...");
            JProgressBar progressBar = new JProgressBar();
            progressBar.setIndeterminate(true);
            
            JPanel panel = new JPanel(new BorderLayout(10, 10));
            panel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
            panel.add(progressLabel, BorderLayout.NORTH);
            panel.add(progressBar, BorderLayout.CENTER);
            
            progressDialog.add(panel);
            progressDialog.pack();
            progressDialog.setLocationRelativeTo(this);
            
            // 在新线程中解析文件
            Thread parseThread = new Thread(() -> {
                try {
                    // 清除当前表格数据
                    SwingUtilities.invokeLater(() -> tableModel.setRowCount(0));
                    
                    // 解析文件
                    packetProcessor.processPcapFile(selectedFile);
                    
                    // 加载数据包到表格
                    List<PacketInfo> packets = packetProcessor.getAllPackets();
                    SwingUtilities.invokeLater(() -> {
                        for (PacketInfo packet : packets) {
                            tableModel.addRow(new Object[]{
                                    packet.getNumber(),
                                    packet.getTimeStr(),
                                    packet.getSource(),
                                    packet.getDestination(),
                                    packet.getProtocol(),
                                    packet.getLength(),
                                    packet.getInfo()
                            });
                        }
                        progressDialog.dispose();
                        // 更新状态栏显示数据包数量
                        statusLabel.setText("就绪 - 共 " + packets.size() + " 个数据包");
                        // 调用新方法显示差异信息
                        showParsingDifferenceInfo(packets.size(), selectedFile.getName());
                    });
                } catch (Exception e) {
                    SwingUtilities.invokeLater(() -> {
                        progressDialog.dispose();
                        JOptionPane.showMessageDialog(this, 
                                "文件解析失败: " + e.getMessage(),
                                "错误", JOptionPane.ERROR_MESSAGE);
                        e.printStackTrace();
                    });
                }
            });
            
            parseThread.start();
            progressDialog.setVisible(true);
        }
    }

    private void startCapture() {
        try {
            // 检查是否已经在抓包
            if (packetProcessor != null && packetProcessor.isCapturing()) {
                JOptionPane.showMessageDialog(this, "已经在抓包中，请先停止当前抓包", 
                        "提示", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            
            // 获取所有网卡设备
            List<PcapNetworkInterface> devices = packetProcessor.getNetworkInterfaces();
            
            if (devices.isEmpty()) {
                JOptionPane.showMessageDialog(this, "未找到可用的网卡设备", 
                        "错误", JOptionPane.ERROR_MESSAGE);
                return;
            }
            
            // 创建网卡选择对话框
            JPanel panel = new JPanel(new BorderLayout(10, 10));
            panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
            
            // 创建复选菜单面板
            JPanel checkBoxPanel = new JPanel(new GridLayout(0, 1, 5, 5));
            JCheckBox[] checkBoxes = new JCheckBox[devices.size()];
            
            // 添加网卡信息到复选菜单
            for (int i = 0; i < devices.size(); i++) {
                PcapNetworkInterface device = devices.get(i);
                String displayName = getDeviceDisplayName(device);
                checkBoxes[i] = new JCheckBox(displayName);
                checkBoxes[i].setActionCommand(device.getName()); // 存储设备的实际名称（用于后续抓包）
                checkBoxPanel.add(checkBoxes[i]);
            }
            
            // 添加滚动面板
            JScrollPane scrollPane = new JScrollPane(checkBoxPanel);
            scrollPane.setPreferredSize(new Dimension(400, 300));
            
            panel.add(new JLabel("请选择要捕获的网卡设备："), BorderLayout.NORTH);
            panel.add(scrollPane, BorderLayout.CENTER);
            
            // 抓包数量输入框
            JPanel packetCountPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
            JLabel countLabel = new JLabel("抓包数量（0表示持续抓包）：");
            JTextField countField = new JTextField(10);
            countField.setText("0");
            packetCountPanel.add(countLabel);
            packetCountPanel.add(countField);
            panel.add(packetCountPanel, BorderLayout.SOUTH);
            
            int result = JOptionPane.showConfirmDialog(this, panel, "选择网卡设备", 
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
            
            if (result == JOptionPane.OK_OPTION) {
                // 找出所有被选中的网卡
                List<String> selectedDeviceNames = new ArrayList<>();
                for (JCheckBox checkBox : checkBoxes) {
                    if (checkBox.isSelected()) {
                        selectedDeviceNames.add(checkBox.getActionCommand());
                    }
                }
                
                if (selectedDeviceNames.isEmpty()) {
                    JOptionPane.showMessageDialog(this, "请至少选择一个网卡设备", 
                            "提示", JOptionPane.INFORMATION_MESSAGE);
                    return;
                }
                
                // 获取抓包数量
                int packetCount = 0;
                try {
                    packetCount = Integer.parseInt(countField.getText());
                    if (packetCount < 0) {
                        packetCount = 0;
                    }
                } catch (NumberFormatException e) {
                    packetCount = 0;
                }
                
                // 开始抓包（当前实现只支持单网卡抓包，选择第一个被选中的网卡）
                try {
                    String firstSelectedDevice = selectedDeviceNames.get(0);
                    statusLabel.setText("正在启动抓包...");
                    packetProcessor.startCapture(firstSelectedDevice, packetCount);
                } catch (Exception e) {
                    JOptionPane.showMessageDialog(this, "抓包启动失败: " + e.getMessage(), 
                            "错误", JOptionPane.ERROR_MESSAGE);
                    e.printStackTrace();
                }
            }
        } catch (PcapNativeException e) {
            JOptionPane.showMessageDialog(this, "获取网卡设备失败: " + e.getMessage(), 
                    "错误", JOptionPane.ERROR_MESSAGE);
            e.printStackTrace();
        }
    }
    
    // 初始化网卡名称映射表
    private void initializeNetworkInterfaceMap() {
        try {
            System.out.println("===== 正在获取网卡信息 =====");
            // 获取所有网络接口
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            for (NetworkInterface ni : Collections.list(interfaces)) {
                // 存储显示名称
                String displayName = ni.getDisplayName();
                String name = ni.getName();
                
                // 打印调试信息
                System.out.println("NetworkInterface名称: " + name);
                System.out.println("NetworkInterface显示名称: " + displayName);
                
                if (displayName != null && !displayName.isEmpty()) {
                    // 使用名称和显示名称都作为键，提高匹配率
                    networkInterfaceNames.put(name.toLowerCase(), displayName);
                    networkInterfaceNames.put(displayName.toLowerCase(), displayName);
                    
                    // 也存储MAC地址作为可能的匹配键
                    byte[] mac = ni.getHardwareAddress();
                    if (mac != null) {
                        StringBuilder macStr = new StringBuilder();
                        for (int i = 0; i < mac.length; i++) {
                            macStr.append(String.format("%02X", mac[i]));
                            if (i < mac.length - 1) macStr.append("-");
                        }
                        String macString = macStr.toString();
                        networkInterfaceNames.put(macString.toLowerCase(), displayName);
                        System.out.println("MAC地址: " + macString);
                    }
                }
                System.out.println("------------------------");
            }
        } catch (SocketException e) {
            e.printStackTrace();
        }
    }
    
    // 获取网卡设备的显示名称（跨平台友好的名称）
    private String getDeviceDisplayName(PcapNetworkInterface device) {
        String deviceName = device.getName();
        String description = device.getDescription();
        
        // 跨平台兼容的设备名称映射
        if (description != null && !description.isEmpty()) {
            description = description.toLowerCase();
            
            // 通用设备类型识别（跨平台）
            if (description.contains("vpn") || description.contains("client")) {
                return "VPN 适配器";
            } else if (description.contains("radmin") || description.contains("famatech")) {
                return "Radmin VPN 适配器";
            } else if (description.contains("realtek") || description.contains("ethernet")) {
                return "以太网适配器";
            } else if (description.contains("virtualbox") || description.contains("oracle") || description.contains("virtual")) {
                return "VirtualBox 虚拟网络适配器";
            } else if (description.contains("wifi") || description.contains("wlan") || description.contains("wireless")) {
                return "无线网络适配器";
            } else if (description.contains("bluetooth")) {
                return "蓝牙网络适配器";
            } else if (description.contains("microsoft") || description.contains("windows")) {
                return "Windows 网络适配器";
            } else if (description.contains("linux") || description.contains("ubuntu") || description.contains("debian")) {
                return "Linux 网络适配器";
            } else if (description.contains("loopback") || description.contains("lo")) {
                return "环回适配器";
            }
        }
        
        // 根据操作系统类型提供不同的默认名称
        String osName = System.getProperty("os.name").toLowerCase();
        
        if (deviceName.contains("NPF") || deviceName.contains("\\Device\\") || deviceName.contains("/dev/")) {
            // Windows 设备命名模式
            if (osName.contains("windows")) {
                // Windows系统：使用GUID识别特定设备
                if (deviceName.contains("{D00F6706")) {
                    return "VPN 适配器";
                } else if (deviceName.contains("{4DB79A89") || deviceName.contains("{BB9A3DCE") || deviceName.contains("{E677E12C")) {
                    return "本地网络适配器";
                } else if (deviceName.contains("{6E7278B7")) {
                    return "Radmin VPN 适配器";
                } else if (deviceName.contains("{C9580EB7")) {
                    return "以太网适配器";
                } else if (deviceName.contains("{F6911827")) {
                    return "VirtualBox 虚拟网络适配器";
                } else {
                    return "网络适配器 (" + extractGUID(deviceName) + ")";
                }
            } else {
                // Linux系统：简化显示名称
                return "网络适配器";
            }
        } else if (deviceName.startsWith("eth") || deviceName.startsWith("en")) {
            // Linux 以太网设备命名模式 (eth0, enp3s0, etc.)
            return "以太网适配器 " + deviceName;
        } else if (deviceName.startsWith("wlan") || deviceName.startsWith("wl")) {
            // Linux 无线设备命名模式
            return "无线适配器 " + deviceName;
        } else if (deviceName.equals("lo") || deviceName.equals("lo0")) {
            // 环回设备
            return "环回适配器";
        }
        
        // 默认返回设备描述或名称
        if (description != null && !description.isEmpty()) {
            return description;
        }
        
        return deviceName;
    }
    
    // 从设备名称中提取GUID
    private String extractGUID(String deviceName) {
        int startIdx = deviceName.indexOf('{');
        int endIdx = deviceName.indexOf('}');
        if (startIdx > 0 && endIdx > startIdx) {
            return deviceName.substring(startIdx, endIdx + 1);
        }
        return deviceName;
    }

    private void pauseCapture() {
        if (packetProcessor != null && packetProcessor.isCapturing()) {
            if (packetProcessor.isPaused()) {
                // 如果已经暂停，则恢复抓包
                packetProcessor.resumeCapture();
            } else {
                // 如果正在抓包但未暂停，则暂停抓包
                packetProcessor.pauseCapture();
            }
        } else {
            JOptionPane.showMessageDialog(this, "没有正在进行的抓包任务", 
                    "提示", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void stopCapture() {
        if (packetProcessor != null && packetProcessor.isCapturing()) {
            JDialog confirmDialog = new JDialog(this, "确认停止", true);
            confirmDialog.setSize(300, 150);
            confirmDialog.setLocationRelativeTo(this);
            
            JPanel panel = new JPanel(new BorderLayout(10, 10));
            panel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
            panel.add(new JLabel("确定要停止当前的抓包任务吗？"), BorderLayout.CENTER);
            
            JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
            JButton okButton = new JButton("确定");
            JButton cancelButton = new JButton("取消");
            
            okButton.addActionListener(e -> {
                confirmDialog.dispose();
                packetProcessor.stopCapture();
            });
            
            cancelButton.addActionListener(e -> {
                confirmDialog.dispose();
            });
            
            buttonPanel.add(okButton);
            buttonPanel.add(cancelButton);
            panel.add(buttonPanel, BorderLayout.SOUTH);
            
            confirmDialog.add(panel);
            confirmDialog.setVisible(true);
        } else {
            JOptionPane.showMessageDialog(this, "没有正在进行的抓包任务", 
                    "提示", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void clearPacketList() {
        tableModel.setRowCount(0);
    }

    private void showAboutDialog() {
        JOptionPane.showMessageDialog(this,
                "Jshark - 网络抓包分析工具\n作者: BiliBili-YIQIUA\n开源协议: MIT\n开源网站: https://gitee.com/bzhanyiqiua/jshark\n版本 1.0\n基于Java 17+、pcap4j库 开发",
                "关于Jshark",
                JOptionPane.INFORMATION_MESSAGE);
    }
    
    private void showParsingDifferenceInfo(int memoryPacketCount, String fileName) {
        // 获取数据库中的实际记录数
        int databasePacketCount = 0;
        if (packetProcessor != null) {
            // 直接从PacketProcessor获取解析时的实际内存计数，而不是getAllPackets()的大小
            databasePacketCount = packetProcessor.getDatabasePacketCount();
            // 重新获取准确的内存计数，确保与日志一致
            memoryPacketCount = packetProcessor.getMemoryPacketCount();
        }
        
        // 计算差异
        int difference = memoryPacketCount - databasePacketCount;
        
        // 添加日志输出以便调试
        System.out.println("pcap文件解析完成，内存计数: " + memoryPacketCount + " 个数据包");
        System.out.println("数据库记录: " + databasePacketCount + " 个数据包");
        if (difference != 0) {
            System.out.println("警告: 内存计数(" + memoryPacketCount + ")与数据库记录(" + databasePacketCount + ")不一致");
            System.out.println("差异: " + Math.abs(difference) + " 个数据包");
            
        }
        
        // 构建简洁的差异信息消息
        StringBuilder message = new StringBuilder();
        message.append(fileName).append(" 解析完成\n\n");
        message.append("内存计数: ").append(memoryPacketCount).append(" 个数据包\n");
        message.append("数据库记录: ").append(databasePacketCount).append(" 个数据包\n");
        
        if (memoryPacketCount != databasePacketCount) {
            message.append("警告: 内存计数(").append(memoryPacketCount).append(")与数据库记录(")
                   .append(databasePacketCount).append(")不一致\n");
            message.append("差异: ").append(Math.abs(difference)).append(" 个数据包");
            message.append("\n我修复了无数次, 还是存在解析差异");
            message.append("\n本作者还没有想到彻底解决的办法");
        } else {
            message.append("✓ 数据包计数一致，共处理 ").append(memoryPacketCount).append(" 个数据包");
        }
        
        // 显示简洁的差异信息对话框
        JOptionPane.showMessageDialog(this,
                message.toString(),
                "解析完成",
                memoryPacketCount == databasePacketCount ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.WARNING_MESSAGE);
    }
    
    private void showProtocolStatistics() {
        // 创建协议统计对话框
        JDialog statsDialog = new JDialog(this, "协议统计", true);
        statsDialog.setSize(800, 600);
        statsDialog.setLocationRelativeTo(this);
        
        JPanel mainPanel = new JPanel(new BorderLayout());
        
        // 创建选项卡面板
        JTabbedPane tabbedPane = new JTabbedPane();
        
        // 协议统计面板
        JPanel protocolPanel = createProtocolStatsPanel();
        tabbedPane.addTab("协议统计", protocolPanel);
        
        // 会话统计面板
        JPanel sessionPanel = createSessionStatsPanel();
        tabbedPane.addTab("会话统计", sessionPanel);
        
        // 总体统计面板
        JPanel overallPanel = createOverallStatsPanel();
        tabbedPane.addTab("总体统计", overallPanel);
        
        mainPanel.add(tabbedPane, BorderLayout.CENTER);
        
        // 添加按钮面板
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        JButton refreshButton = new JButton("刷新");
        JButton closeButton = new JButton("关闭");
        
        refreshButton.addActionListener(e -> refreshStatistics(tabbedPane));
        closeButton.addActionListener(e -> statsDialog.dispose());
        
        buttonPanel.add(refreshButton);
        buttonPanel.add(closeButton);
        mainPanel.add(buttonPanel, BorderLayout.SOUTH);
        
        statsDialog.add(mainPanel);
        statsDialog.setVisible(true);
    }
    
    private JPanel createProtocolStatsPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        
        // 创建表头
        String[] columnNames = {"协议", "数量", "百分比", "总字节数", "平均包大小"};
        DefaultTableModel model = new DefaultTableModel(columnNames, 0);
        JTable table = new JTable(model);
        
        // 填充数据
        if (packetProcessor != null) {
            var stats = packetProcessor.getProtocolStatistics();
            var overallStats = stats.getOverallStats();
            var protocolStats = stats.getProtocolStats();
            int totalPackets = overallStats.getTotalPackets();
            
            for (var entry : protocolStats.entrySet()) {
                String protocol = entry.getKey();
                var stat = entry.getValue();
                double percentage = totalPackets > 0 ? (stat.getPacketCount() * 100.0 / totalPackets) : 0;
                double avgSize = stat.getPacketCount() > 0 ? stat.getAveragePacketSize() : 0;
                
                model.addRow(new Object[]{
                    protocol,
                    stat.getPacketCount(),
                    String.format("%.2f%%", percentage),
                    com.Jshark.util.SizeFormatter.formatBytes(stat.getTotalBytes()),
                    com.Jshark.util.SizeFormatter.formatPacketSize(avgSize)
                });
            }
        }
        
        JScrollPane scrollPane = new JScrollPane(table);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        return panel;
    }
    
    private JPanel createSessionStatsPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        
        // 创建表头
        String[] columnNames = {"源地址:端口", "目标地址:端口", "包数量", "总字节数", "平均包大小"};
        DefaultTableModel model = new DefaultTableModel(columnNames, 0);
        JTable table = new JTable(model);
        
        // 填充数据
        if (packetProcessor != null) {
            var stats = packetProcessor.getProtocolStatistics();
            var sessionStats = stats.getSessionStats();
            
            for (var entry : sessionStats.entrySet()) {
                String sessionKey = entry.getKey();
                var stat = entry.getValue();
                
                // 解析会话字符串（格式：源地址:端口->目标地址:端口）
                String[] parts = sessionKey.split(" -> ");
                if (parts.length == 2) {
                    String source = parts[0];
                    String destination = parts[1];
                    
                    model.addRow(new Object[]{
                        source,
                        destination,
                        stat.getPacketCount(),
                        com.Jshark.util.SizeFormatter.formatBytes(stat.getTotalBytes()),
                        com.Jshark.util.SizeFormatter.formatPacketSize(stat.getAveragePacketSize())
                    });
                }
            }
        }
        
        JScrollPane scrollPane = new JScrollPane(table);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        return panel;
    }
    
    private JPanel createOverallStatsPanel() {
        JPanel panel = new JPanel(new GridLayout(0, 2, 10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
        
        if (packetProcessor != null) {
            var stats = packetProcessor.getProtocolStatistics();
            var overallStats = stats.getOverallStats();
            var protocolStats = stats.getProtocolStats();
            var sessionStats = stats.getSessionStats();
            
            // 总体统计信息
            panel.add(new JLabel("总数据包数:"));
            panel.add(new JLabel(String.valueOf(overallStats.getTotalPackets())));
            
            panel.add(new JLabel("总字节数:"));
            panel.add(new JLabel(com.Jshark.util.SizeFormatter.formatBytes(overallStats.getTotalBytes())));
            
            panel.add(new JLabel("平均包大小:"));
            panel.add(new JLabel(com.Jshark.util.SizeFormatter.formatPacketSize(
                overallStats.getTotalPackets() > 0 ? 
                (double) overallStats.getTotalBytes() / overallStats.getTotalPackets() : 0)));
            
            panel.add(new JLabel("持续时间:"));
            panel.add(new JLabel(String.format("%.2f 秒", overallStats.getDuration() / 1000.0)));
            
            panel.add(new JLabel("数据包速率:"));
            panel.add(new JLabel(String.format("%.2f 包/秒", overallStats.getPacketsPerSecond())));
            
            panel.add(new JLabel("数据速率:"));
            panel.add(new JLabel(com.Jshark.util.SizeFormatter.formatDataRate(overallStats.getBytesPerSecond())));
            
            // 协议分布
            panel.add(new JLabel("协议数量:"));
            panel.add(new JLabel(String.valueOf(protocolStats.size())));
            
            panel.add(new JLabel("会话数量:"));
            panel.add(new JLabel(String.valueOf(sessionStats.size())));
        } else {
            panel.add(new JLabel("没有可用的统计信息"));
        }
        
        return panel;
    }
    
    private void refreshStatistics(JTabbedPane tabbedPane) {
        // 刷新所有选项卡
        tabbedPane.setComponentAt(0, createProtocolStatsPanel());
        tabbedPane.setComponentAt(1, createSessionStatsPanel());
        tabbedPane.setComponentAt(2, createOverallStatsPanel());
    }
    
    private void showStreamTracker() {
        // 创建流跟踪对话框
        JDialog streamDialog = new JDialog(this, "TCP/UDP流跟踪", true);
        streamDialog.setSize(1000, 700);
        streamDialog.setLocationRelativeTo(this);
        
        JPanel mainPanel = new JPanel(new BorderLayout());
        
        // 创建选项卡面板
        JTabbedPane tabbedPane = new JTabbedPane();
        
        // 流会话列表面板
        JPanel sessionListPanel = createStreamSessionListPanel();
        tabbedPane.addTab("流会话列表", sessionListPanel);
        
        // 流内容查看面板
        JPanel streamContentPanel = createStreamContentPanel();
        tabbedPane.addTab("流内容查看", streamContentPanel);
        
        mainPanel.add(tabbedPane, BorderLayout.CENTER);
        
        // 添加按钮面板
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        JButton refreshButton = new JButton("刷新");
        JButton clearButton = new JButton("清空");
        JButton closeButton = new JButton("关闭");
        
        refreshButton.addActionListener(e -> refreshStreamTracker(tabbedPane));
        clearButton.addActionListener(e -> clearStreamTracker());
        closeButton.addActionListener(e -> streamDialog.dispose());
        
        buttonPanel.add(refreshButton);
        buttonPanel.add(clearButton);
        buttonPanel.add(closeButton);
        mainPanel.add(buttonPanel, BorderLayout.SOUTH);
        
        streamDialog.add(mainPanel);
        streamDialog.setVisible(true);
    }
    
    private JPanel createStreamSessionListPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        
        // 创建表头
        String[] columnNames = {"会话ID", "协议", "源地址:端口", "目标地址:端口", "包数量", "总字节数", "开始时间", "结束时间"};
        DefaultTableModel model = new DefaultTableModel(columnNames, 0);
        JTable table = new JTable(model);
        
        // 填充数据
        if (streamTracker != null) {
            var sessions = streamTracker.getSessions();
            for (var session : sessions) {
                String sessionId = session.getSessionKey();
                
                model.addRow(new Object[]{
                    sessionId,
                    session.getProtocol(),
                    session.getSource() + ":" + getPortFromAddress(session.getSource()),
                    session.getDestination() + ":" + getPortFromAddress(session.getDestination()),
                    session.getTotalPackets(),
                    session.getTotalBytes(),
                    formatTimestamp(session.getStartTime()),
                    formatTimestamp(session.getEndTime())
                });
            }
        }
        
        // 添加选择监听器
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int selectedRow = table.getSelectedRow();
                if (selectedRow != -1) {
                    String sessionId = (String) table.getValueAt(selectedRow, 0);
                    showStreamContent(sessionId);
                }
            }
        });
        
        JScrollPane scrollPane = new JScrollPane(table);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        return panel;
    }
    
    private JPanel createStreamContentPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        
        // 创建文本区域用于显示流内容
        JTextArea contentArea = new JTextArea();
        contentArea.setEditable(false);
        contentArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        contentArea.setLineWrap(false);
        contentArea.setWrapStyleWord(false);
        
        JScrollPane scrollPane = new JScrollPane(contentArea);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        return panel;
    }
    
    private void showStreamContent(String sessionId) {
        // 这里可以实现在流内容查看面板中显示特定会话的详细内容
        // 暂时留空，后续可以根据需要实现
    }
    
    private void refreshStreamTracker(JTabbedPane tabbedPane) {
        // 刷新流跟踪器选项卡
        tabbedPane.setComponentAt(0, createStreamSessionListPanel());
        tabbedPane.setComponentAt(1, createStreamContentPanel());
    }
    
    private void clearStreamTracker() {
        if (streamTracker != null) {
            streamTracker.clear();
            JOptionPane.showMessageDialog(this, "流跟踪器已清空", "清空完成", JOptionPane.INFORMATION_MESSAGE);
        }
    }
    
    private void showThreatPrediction() {
        // 创建威胁预测对话框
        JDialog threatDialog = new JDialog(this, "网络威胁预测", true);
        threatDialog.setSize(1200, 800);
        threatDialog.setLocationRelativeTo(this);
        
        JPanel mainPanel = new JPanel(new BorderLayout());
        
        // 创建选项卡面板
        JTabbedPane tabbedPane = new JTabbedPane();
        
        // 威胁检测结果面板
        JPanel threatResultsPanel = createThreatResultsPanel();
        tabbedPane.addTab("威胁检测结果", threatResultsPanel);
        
        // 攻击类型统计面板
        JPanel attackStatsPanel = createAttackStatsPanel();
        tabbedPane.addTab("攻击类型统计", attackStatsPanel);
        
        // 详细分析面板
        JPanel detailedAnalysisPanel = createDetailedAnalysisPanel();
        tabbedPane.addTab("详细分析", detailedAnalysisPanel);
        
        mainPanel.add(tabbedPane, BorderLayout.CENTER);
        
        // 添加按钮面板
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        JButton analyzeButton = new JButton("开始分析");
        JButton refreshButton = new JButton("刷新");
        JButton loadConfigButton = new JButton("加载配置");
        JButton exportButton = new JButton("导出报告");
        JButton closeButton = new JButton("关闭");
        
        analyzeButton.addActionListener(e -> performThreatAnalysis(tabbedPane));
        refreshButton.addActionListener(e -> refreshThreatAnalysis(tabbedPane));
        loadConfigButton.addActionListener(e -> loadThreatConfig());
        exportButton.addActionListener(e -> exportThreatReport());
        closeButton.addActionListener(e -> threatDialog.dispose());
        
        buttonPanel.add(analyzeButton);
        buttonPanel.add(refreshButton);
        buttonPanel.add(loadConfigButton);
        buttonPanel.add(exportButton);
        buttonPanel.add(closeButton);
        mainPanel.add(buttonPanel, BorderLayout.SOUTH);
        
        threatDialog.add(mainPanel);
        threatDialog.setVisible(true);
    }
    
    private JPanel createThreatResultsPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        
        // 创建威胁结果表格
        String[] columnNames = {"威胁ID", "攻击类型", "威胁级别", "源IP", "目标IP", "检测时间", "描述"};
        DefaultTableModel model = new DefaultTableModel(columnNames, 0);
        JTable table = new JTable(model);
        
        // 设置表格属性
        table.setRowHeight(25);
        table.setAutoCreateRowSorter(true);
        
        JScrollPane scrollPane = new JScrollPane(table);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        return panel;
    }
    
    private JPanel createAttackStatsPanel() {
        JPanel panel = new JPanel(new GridLayout(0, 2, 10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
        
        // 添加攻击类型统计信息
        panel.add(new JLabel("端口扫描检测:"));
        panel.add(new JLabel("0 次"));
        
        panel.add(new JLabel("暴力破解检测:"));
        panel.add(new JLabel("0 次"));
        
        panel.add(new JLabel("DDoS攻击检测:"));
        panel.add(new JLabel("0 次"));
        
        panel.add(new JLabel("注入攻击检测:"));
        panel.add(new JLabel("0 次"));
        
        panel.add(new JLabel("数据窃取检测:"));
        panel.add(new JLabel("0 次"));
        
        panel.add(new JLabel("总威胁数量:"));
        panel.add(new JLabel("0 个"));
        
        return panel;
    }
    
    private JPanel createDetailedAnalysisPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        
        // 创建详细分析文本区域
        JTextArea analysisArea = new JTextArea();
        analysisArea.setEditable(false);
        analysisArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        analysisArea.setText("请点击'开始分析'按钮进行网络威胁检测...");
        
        JScrollPane scrollPane = new JScrollPane(analysisArea);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        return panel;
    }
    
    private void performThreatAnalysis(JTabbedPane tabbedPane) {
        // 执行威胁分析
        if (threatPredictor != null && packetProcessor != null) {
            try {
                List<PacketInfo> packets = packetProcessor.getAllPackets();
                List<NetworkThreatPredictor.DetectedThreat> threats = threatPredictor.analyzePackets(packets);
                
                // 更新威胁结果表格
                updateThreatResultsTable(threats, tabbedPane);
                
                // 更新攻击统计信息
                updateAttackStats(threats, tabbedPane);
                
                // 更新详细分析
                updateDetailedAnalysis(threats, tabbedPane);
                
                JOptionPane.showMessageDialog(this, 
                    "威胁分析完成！共检测到 " + threats.size() + " 个潜在威胁", 
                    "分析完成", JOptionPane.INFORMATION_MESSAGE);
            } catch (SQLException e) {
                JOptionPane.showMessageDialog(this, 
                    "获取数据包失败: " + e.getMessage(), 
                    "数据库错误", JOptionPane.ERROR_MESSAGE);
            }
        } else {
            JOptionPane.showMessageDialog(this, 
                "威胁预测器或数据包处理器未初始化", 
                "错误", JOptionPane.ERROR_MESSAGE);
        }
    }
    
    private void updateThreatResultsTable(List<NetworkThreatPredictor.DetectedThreat> threats, JTabbedPane tabbedPane) {
        // 获取威胁结果表格
        JPanel threatPanel = (JPanel) tabbedPane.getComponentAt(0);
        JScrollPane scrollPane = (JScrollPane) threatPanel.getComponent(0);
        JTable table = (JTable) scrollPane.getViewport().getView();
        DefaultTableModel model = (DefaultTableModel) table.getModel();
        
        // 清空现有数据
        model.setRowCount(0);
        
        // 添加检测到的威胁
        for (int i = 0; i < threats.size(); i++) {
            NetworkThreatPredictor.DetectedThreat threat = threats.get(i);
            model.addRow(new Object[]{
                i + 1,
                threat.getThreatType(),
                threat.getSeverity(),
                threat.getSourceIP(),
                threat.getTargetIP(), // 使用威胁对象中的目标IP
                formatTimestamp(threat.getTimestamp()),
                threat.getDescription()
            });
        }
    }
    
    private void updateAttackStats(List<NetworkThreatPredictor.DetectedThreat> threats, JTabbedPane tabbedPane) {
        // 获取攻击统计面板
        JPanel statsPanel = (JPanel) tabbedPane.getComponentAt(1);
        
        // 统计各类攻击数量
        int portScanCount = 0;
        int bruteForceCount = 0;
        int ddosCount = 0;
        int injectionCount = 0;
        int dataTheftCount = 0;
        
        for (NetworkThreatPredictor.DetectedThreat threat : threats) {
            String attackType = threat.getThreatType();
            if (attackType.contains("端口扫描") || attackType.contains("Port Scan") || attackType.contains("子域名扫描") || attackType.contains("IP段扫描")) {
                portScanCount++;
            } else if (attackType.contains("暴力破解") || attackType.contains("Brute Force")) {
                bruteForceCount++;
            } else if (attackType.contains("DDoS") || attackType.contains("流量压制")) {
                ddosCount++;
            } else if (attackType.contains("注入") || attackType.contains("Injection") || attackType.contains("SQL") || attackType.contains("XSS") || attackType.contains("缓冲区溢出") || attackType.contains("协议漏洞")) {
                injectionCount++;
            } else if (attackType.contains("数据窃取") || attackType.contains("Data Theft") || attackType.contains("数据泄露") || attackType.contains("勒索软件") || attackType.contains("木马") || attackType.contains("后门") || attackType.contains("DNS劫持")) {
                dataTheftCount++;
            }
        }
        
        // 更新统计信息
        Component[] components = statsPanel.getComponents();
        for (int i = 0; i < components.length; i += 2) {
            if (i + 1 < components.length) {
                JLabel label = (JLabel) components[i];
                JLabel valueLabel = (JLabel) components[i + 1];
                
                if (label.getText().equals("端口扫描检测:")) {
                    valueLabel.setText(portScanCount + " 次");
                } else if (label.getText().equals("暴力破解检测:")) {
                    valueLabel.setText(bruteForceCount + " 次");
                } else if (label.getText().equals("DDoS攻击检测:")) {
                    valueLabel.setText(ddosCount + " 次");
                } else if (label.getText().equals("注入攻击检测:")) {
                    valueLabel.setText(injectionCount + " 次");
                } else if (label.getText().equals("数据窃取检测:")) {
                    valueLabel.setText(dataTheftCount + " 次");
                } else if (label.getText().equals("总威胁数量:")) {
                    valueLabel.setText(threats.size() + " 个");
                }
            }
        }
    }
    
    private void updateDetailedAnalysis(List<NetworkThreatPredictor.DetectedThreat> threats, JTabbedPane tabbedPane) {
        // 获取详细分析面板
        JPanel analysisPanel = (JPanel) tabbedPane.getComponentAt(2);
        JScrollPane scrollPane = (JScrollPane) analysisPanel.getComponent(0);
        JTextArea analysisArea = (JTextArea) scrollPane.getViewport().getView();
        
        // 构建详细分析文本
        StringBuilder analysisText = new StringBuilder();
        analysisText.append("=== 网络威胁详细分析报告 ===\n");
        analysisText.append("分析时间: ").append(new java.util.Date()).append("\n\n");
        
        if (threats.isEmpty()) {
            analysisText.append("✓ 未检测到明显的网络威胁\n");
            analysisText.append("✓ 网络流量正常\n");
            analysisText.append("✓ 建议继续保持监控\n");
        } else {
            analysisText.append("检测到 ").append(threats.size()).append(" 个潜在威胁:\n\n");
            
            for (int i = 0; i < threats.size(); i++) {
                NetworkThreatPredictor.DetectedThreat threat = threats.get(i);
                analysisText.append("威胁 ").append(i + 1).append(":\n");
                analysisText.append("  攻击类型: ").append(threat.getThreatType()).append("\n");
                analysisText.append("  威胁级别: ").append(threat.getSeverity()).append("\n");
                analysisText.append("  源IP: ").append(threat.getSourceIP()).append("\n");
                analysisText.append("  检测时间: ").append(formatTimestamp(threat.getTimestamp())).append("\n");
                analysisText.append("  描述: ").append(threat.getDescription()).append("\n\n");
            }
            
            analysisText.append("=== 安全建议 ===\n");
            analysisText.append("1. 检查防火墙规则配置\n");
            analysisText.append("2. 监控可疑IP地址活动\n");
            analysisText.append("3. 更新系统和应用程序补丁\n");
            analysisText.append("4. 加强访问控制策略\n");
        }
        
        analysisArea.setText(analysisText.toString());
    }
    
    private void refreshThreatAnalysis(JTabbedPane tabbedPane) {
        // 刷新威胁分析选项卡
        tabbedPane.setComponentAt(0, createThreatResultsPanel());
        tabbedPane.setComponentAt(1, createAttackStatsPanel());
        tabbedPane.setComponentAt(2, createDetailedAnalysisPanel());
    }
    
    private void exportThreatReport() {
        // 导出威胁报告
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("导出威胁报告");
        fileChooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("文本文件 (*.txt)", "txt"));
        
        int userSelection = fileChooser.showSaveDialog(this);
        if (userSelection == JFileChooser.APPROVE_OPTION) {
            File file = fileChooser.getSelectedFile();
            if (!file.getName().toLowerCase().endsWith(".txt")) {
                file = new File(file.getAbsolutePath() + ".txt");
            }
            
            try (java.io.FileWriter writer = new java.io.FileWriter(file)) {
                writer.write("网络威胁检测报告\n");
                writer.write("生成时间: " + new java.util.Date() + "\n\n");
                writer.write("威胁检测结果将在这里显示...\n");
                JOptionPane.showMessageDialog(this, "威胁报告已导出到: " + file.getAbsolutePath(), 
                    "导出成功", JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception e) {
                JOptionPane.showMessageDialog(this, "导出失败: " + e.getMessage(), 
                    "错误", JOptionPane.ERROR_MESSAGE);
            }
        }
    }
    
    private void loadThreatConfig() {
        // 创建配置管理对话框
        JDialog configDialog = new JDialog(this, "威胁检测配置管理", true);
        configDialog.setSize(800, 600);
        configDialog.setLocationRelativeTo(this);
        
        JPanel mainPanel = new JPanel(new BorderLayout());
        
        // 创建选项卡面板
        JTabbedPane tabbedPane = new JTabbedPane();
        
        // 配置文件加载面板
        JPanel fileLoadPanel = createConfigFileLoadPanel();
        tabbedPane.addTab("配置文件加载", fileLoadPanel);
        
        // 配置查看面板
        JPanel configViewPanel = createConfigViewPanel();
        tabbedPane.addTab("当前配置", configViewPanel);
        
        // 配置编辑面板
        JPanel configEditPanel = createConfigEditPanel();
        tabbedPane.addTab("配置编辑", configEditPanel);
        
        mainPanel.add(tabbedPane, BorderLayout.CENTER);
        
        // 添加按钮面板
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        JButton closeButton = new JButton("关闭");
        closeButton.addActionListener(e -> configDialog.dispose());
        
        buttonPanel.add(closeButton);
        mainPanel.add(buttonPanel, BorderLayout.SOUTH);
        
        configDialog.add(mainPanel);
        configDialog.setVisible(true);
    }
    
    private JPanel createConfigFileLoadPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
        
        // 创建文件选择区域
        JPanel filePanel = new JPanel(new GridLayout(0, 1, 10, 10));
        
        // 当前配置文件路径显示
        currentConfigLabel = new JLabel("当前配置文件: " + getCurrentConfigPath());
        filePanel.add(currentConfigLabel);
        
        // 文件选择按钮
        JButton selectFileButton = new JButton("选择配置文件");
        selectFileButton.addActionListener(e -> {
            JFileChooser fileChooser = new JFileChooser();
            fileChooser.setDialogTitle("选择配置文件");
            fileChooser.setCurrentDirectory(new File("config"));
            
            // 添加YAML文件过滤器
            fileChooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
                    "YAML配置文件 (*.yaml, *.yml)", "yaml", "yml"));
            
            int result = fileChooser.showOpenDialog(this);
            if (result == JFileChooser.APPROVE_OPTION) {
                File selectedFile = fileChooser.getSelectedFile();
                
                try {
                    // 调用threatPredictor的reloadConfiguration方法，传入新的配置文件路径
                    if (threatPredictor != null) {
                        threatPredictor.reloadConfiguration(selectedFile.getAbsolutePath());
                        currentConfigLabel.setText("当前配置文件: " + selectedFile.getAbsolutePath());
                        JOptionPane.showMessageDialog(this, 
                                "配置文件加载成功: " + selectedFile.getName(),
                                "成功", JOptionPane.INFORMATION_MESSAGE);
                    } else {
                        JOptionPane.showMessageDialog(this, 
                                "威胁预测器未初始化",
                                "错误", JOptionPane.ERROR_MESSAGE);
                    }
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(this, 
                            "配置文件加载失败: " + ex.getMessage(),
                            "错误", JOptionPane.ERROR_MESSAGE);
                    ex.printStackTrace();
                }
            }
        });
        filePanel.add(selectFileButton);
        
        // 生成默认配置示例按钮
        JButton createExampleButton = new JButton("生成默认配置示例");
        createExampleButton.setToolTipText("生成一个包含详细注释的默认配置文件示例，帮助您了解配置文件的正确写法");
        createExampleButton.addActionListener(e -> createExampleConfigFile());
        filePanel.add(createExampleButton);
        
        // 重新加载默认配置按钮
        JButton reloadDefaultButton = new JButton("重新加载默认配置");
        reloadDefaultButton.addActionListener(e -> {
            if (threatPredictor != null) {
                threatPredictor.reloadConfiguration();
                currentConfigLabel.setText("当前配置文件: 默认配置");
                JOptionPane.showMessageDialog(this, 
                        "默认配置已重新加载",
                        "成功", JOptionPane.INFORMATION_MESSAGE);
            }
        });
        filePanel.add(reloadDefaultButton);
        
        panel.add(filePanel, BorderLayout.NORTH);
        
        // 添加配置说明文本区域
        JTextArea helpArea = new JTextArea();
        helpArea.setEditable(false);
        helpArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        helpArea.setText("配置文件说明:\n" +
                        "• 配置文件格式为YAML\n" +
                        "• 可以调整检测阈值、启用/禁用检测规则\n" +
                        "• 支持自定义检测规则\n" +
                        "• 配置文件位于config目录下\n" +
                        "• 点击'生成默认配置示例'按钮可以创建一个\n" +
                        "  包含详细注释的配置文件示例，帮助您了解\n" +
                        "  配置文件的正确写法");
        
        JScrollPane helpScrollPane = new JScrollPane(helpArea);
        helpScrollPane.setBorder(BorderFactory.createTitledBorder("配置说明"));
        panel.add(helpScrollPane, BorderLayout.CENTER);
        
        return panel;
    }
    
    private JPanel createConfigViewPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        
        // 创建配置信息文本区域
        JTextArea configArea = new JTextArea();
        configArea.setEditable(false);
        configArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        
        // 获取当前配置信息
        String configInfo = getCurrentConfigInfo();
        configArea.setText(configInfo);
        
        JScrollPane scrollPane = new JScrollPane(configArea);
        scrollPane.setBorder(BorderFactory.createTitledBorder("当前配置详情"));
        panel.add(scrollPane, BorderLayout.CENTER);
        
        return panel;
    }
    
    private JPanel createConfigEditPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        // 创建配置编辑区域
        JPanel editPanel = new JPanel(new GridLayout(0, 2, 10, 10));
        
        // 添加配置编辑控件
        editPanel.add(new JLabel("端口扫描阈值:"));
        JTextField portScanField = new JTextField("15");
        editPanel.add(portScanField);
        
        editPanel.add(new JLabel("暴力破解阈值:"));
        JTextField bruteForceField = new JTextField("8");
        editPanel.add(bruteForceField);
        
        editPanel.add(new JLabel("DDoS攻击阈值:"));
        JTextField ddosField = new JTextField("150");
        editPanel.add(ddosField);
        
        editPanel.add(new JLabel("时间窗口(毫秒):"));
        JTextField timeWindowField = new JTextField("60000");
        editPanel.add(timeWindowField);
        
        editPanel.add(new JLabel("DNS包阈值:"));
        JTextField dnsPacketField = new JTextField("30");
        editPanel.add(dnsPacketField);
        
        editPanel.add(new JLabel("DNS响应大小阈值:"));
        JTextField dnsResponseSizeField = new JTextField("2000");
        editPanel.add(dnsResponseSizeField);
        
        editPanel.add(new JLabel("大数据包阈值:"));
        JTextField largePacketField = new JTextField("3000");
        editPanel.add(largePacketField);
        
        editPanel.add(new JLabel("数据传输阈值:"));
        JTextField dataTransferField = new JTextField("500000");
        editPanel.add(dataTransferField);
        
        editPanel.add(new JLabel("加密包阈值:"));
        JTextField encryptedPacketField = new JTextField("10");
        editPanel.add(encryptedPacketField);
        
        editPanel.add(new JLabel("启用端口扫描检测:"));
        JCheckBox portScanCheckbox = new JCheckBox("", true);
        editPanel.add(portScanCheckbox);
        
        editPanel.add(new JLabel("启用暴力破解检测:"));
        JCheckBox bruteForceCheckbox = new JCheckBox("", true);
        editPanel.add(bruteForceCheckbox);
        
        editPanel.add(new JLabel("启用DDoS检测:"));
        JCheckBox ddosCheckbox = new JCheckBox("", true);
        editPanel.add(ddosCheckbox);
        
        editPanel.add(new JLabel("启用反射攻击检测:"));
        JCheckBox reflectionCheckbox = new JCheckBox("", true);
        editPanel.add(reflectionCheckbox);
        
        editPanel.add(new JLabel("启用注入攻击检测:"));
        JCheckBox injectionCheckbox = new JCheckBox("", true);
        editPanel.add(injectionCheckbox);
        
        editPanel.add(new JLabel("启用数据窃取检测:"));
        JCheckBox dataTheftCheckbox = new JCheckBox("", true);
        editPanel.add(dataTheftCheckbox);
        
        editPanel.add(new JLabel("启用勒索软件检测:"));
        JCheckBox ransomwareCheckbox = new JCheckBox("", true);
        editPanel.add(ransomwareCheckbox);
        
        editPanel.add(new JLabel("使用高级检测:"));
        JCheckBox advancedDetectionCheckbox = new JCheckBox("", false);
        editPanel.add(advancedDetectionCheckbox);
        
        editPanel.add(new JLabel("混合模式:"));
        JCheckBox hybridModeCheckbox = new JCheckBox("", false);
        editPanel.add(hybridModeCheckbox);
        
        editPanel.add(new JLabel("ML分类器类型:"));
        JComboBox<String> mlClassifierCombo = new JComboBox<>(new String[]{"J48", "RandomForest", "SVM", "NaiveBayes"});
        mlClassifierCombo.setSelectedItem("J48");
        editPanel.add(mlClassifierCombo);
        
        // 添加更多配置项以展示滚动条效果
        editPanel.add(new JLabel("自定义规则1:"));
        JTextField customRule1Field = new JTextField("自定义规则内容1");
        editPanel.add(customRule1Field);
        
        editPanel.add(new JLabel("自定义规则2:"));
        JTextField customRule2Field = new JTextField("自定义规则内容2");
        editPanel.add(customRule2Field);
        
        editPanel.add(new JLabel("自定义规则3:"));
        JTextField customRule3Field = new JTextField("自定义规则内容3");
        editPanel.add(customRule3Field);
        
        editPanel.add(new JLabel("自定义规则4:"));
        JTextField customRule4Field = new JTextField("自定义规则内容4");
        editPanel.add(customRule4Field);
        
        editPanel.add(new JLabel("自定义规则5:"));
        JTextField customRule5Field = new JTextField("自定义规则内容5");
        editPanel.add(customRule5Field);
        
        // 创建滚动面板，将编辑面板放入其中
        JScrollPane scrollPane = new JScrollPane(editPanel);
        scrollPane.setVerticalScrollBarPolicy(JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED);
        scrollPane.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        scrollPane.setBorder(BorderFactory.createTitledBorder("威胁检测配置编辑"));
        
        // 设置滚动面板的首选大小，确保滚动条出现
        scrollPane.setPreferredSize(new Dimension(750, 400));
        
        panel.add(scrollPane, BorderLayout.CENTER);
        
        // 添加按钮面板
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.CENTER));
        JButton applyButton = new JButton("应用配置");
        JButton saveButton = new JButton("保存到文件");
        JButton resetButton = new JButton("重置");
        
        applyButton.addActionListener(e -> applyConfigChanges(
                portScanField.getText(), bruteForceField.getText(), ddosField.getText(),
                timeWindowField.getText(), dnsPacketField.getText(), dnsResponseSizeField.getText(),
                largePacketField.getText(), dataTransferField.getText(), encryptedPacketField.getText(),
                portScanCheckbox.isSelected(), bruteForceCheckbox.isSelected(), ddosCheckbox.isSelected(),
                reflectionCheckbox.isSelected(), injectionCheckbox.isSelected(), dataTheftCheckbox.isSelected(),
                ransomwareCheckbox.isSelected(), advancedDetectionCheckbox.isSelected(), 
                hybridModeCheckbox.isSelected(), (String) mlClassifierCombo.getSelectedItem(),
                customRule1Field.getText(), customRule2Field.getText(), customRule3Field.getText(),
                customRule4Field.getText(), customRule5Field.getText()
        ));
        
        saveButton.addActionListener(e -> saveConfigToFile(
                portScanField.getText(), bruteForceField.getText(), ddosField.getText(),
                timeWindowField.getText(), dnsPacketField.getText(), dnsResponseSizeField.getText(),
                largePacketField.getText(), dataTransferField.getText(), encryptedPacketField.getText(),
                portScanCheckbox.isSelected(), bruteForceCheckbox.isSelected(), ddosCheckbox.isSelected(),
                reflectionCheckbox.isSelected(), injectionCheckbox.isSelected(), dataTheftCheckbox.isSelected(),
                ransomwareCheckbox.isSelected(), advancedDetectionCheckbox.isSelected(), 
                hybridModeCheckbox.isSelected(), (String) mlClassifierCombo.getSelectedItem(),
                customRule1Field.getText(), customRule2Field.getText(), customRule3Field.getText(),
                customRule4Field.getText(), customRule5Field.getText()
        ));
        
        resetButton.addActionListener(e -> resetConfigFields(
                portScanField, bruteForceField, ddosField, timeWindowField,
                dnsPacketField, dnsResponseSizeField, largePacketField, dataTransferField, encryptedPacketField,
                portScanCheckbox, bruteForceCheckbox, ddosCheckbox, reflectionCheckbox, injectionCheckbox,
                dataTheftCheckbox, ransomwareCheckbox, advancedDetectionCheckbox, hybridModeCheckbox, mlClassifierCombo,
                customRule1Field, customRule2Field, customRule3Field, customRule4Field, customRule5Field
        ));
        
        buttonPanel.add(applyButton);
        buttonPanel.add(saveButton);
        buttonPanel.add(resetButton);
        
        panel.add(buttonPanel, BorderLayout.SOUTH);
        
        return panel;
    }
    
    private String getCurrentConfigPath() {
        // 返回当前配置文件的路径
        File configFile = new File("config/threat_detection_rules.yaml");
        if (configFile.exists()) {
            return configFile.getAbsolutePath();
        } else {
            return "默认配置";
        }
    }
    
    private String getCurrentConfigInfo() {
        // 获取当前配置的详细信息
        StringBuilder info = new StringBuilder();
        info.append("=== 当前威胁检测配置 ===\n\n");
        
        if (threatPredictor != null) {
            // 这里需要从threatPredictor获取配置信息
            // 由于配置信息存储在内部，我们显示一些基本信息
            info.append("配置状态: 已加载\n");
            info.append("检测引擎: 传统方法 + 高级检测\n");
            info.append("检测规则: 端口扫描、暴力破解、DDoS等\n");
            info.append("更新时间: " + new java.util.Date() + "\n");
        } else {
            info.append("配置状态: 未初始化\n");
        }
        
        info.append("\n=== 配置说明 ===\n");
        info.append("• 可以通过配置文件调整检测灵敏度\n");
        info.append("• 支持自定义检测规则\n");
        info.append("• 配置修改后需要重新加载生效\n");
        
        return info.toString();
    }
    
    private void createExampleConfigFile() {
        try {
            File configDir = new File("config");
            if (!configDir.exists()) {
                configDir.mkdirs();
            }
            
            // 创建示例配置文件
            File exampleFile = new File("config/threat_detection_rules_example.yaml");
            
            // 生成详细的示例配置文件内容
            String exampleContent = generateDetailedExampleConfig();
            
            // 写入文件
            java.nio.file.Files.write(exampleFile.toPath(), exampleContent.getBytes());
            
            // 显示成功消息，并提供文件路径
            JOptionPane.showMessageDialog(this, 
                    "默认配置文件示例已生成！\n" +
                    "文件路径: " + exampleFile.getAbsolutePath() + "\n\n" +
                    "这个示例文件包含了完整的配置结构和详细注释，\n" +
                    "可以帮助您了解如何正确编写配置文件。\n\n" +
                    "请查看生成的示例文件，然后根据您的需求进行修改。",
                    "默认配置示例生成成功", JOptionPane.INFORMATION_MESSAGE);
                    
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, 
                    "创建默认配置文件示例失败: " + e.getMessage(),
                    "错误", JOptionPane.ERROR_MESSAGE);
        }
    }
    
    private String generateDetailedExampleConfig() {
        return "# ===============================================\n" +
               "# Jshark 网络威胁检测规则配置示例\n" +
               "# ===============================================\n" +
               "#\n" +
               "# 这个文件展示了如何正确编写威胁检测配置文件\n" +
               "# 所有配置项都有详细的注释说明\n" +
               "#\n" +
               "# 使用说明:\n" +
               "# 1. 将此文件重命名为 'threat_detection_rules.yaml'\n" +
               "# 2. 放置在 'config/' 目录下\n" +
               "# 3. 根据您的网络环境调整参数\n" +
               "# 4. 启动Jshark应用程序\n" +
               "#\n" +
               "# 生成时间: " + new java.util.Date() + "\n\n" +
               "\n" +
               "# ===============================================\n" +
               "# 1. 基本检测阈值配置\n" +
               "# ===============================================\n" +
               "\n" +
               "# 端口扫描检测阈值\n" +
               "# 说明: 在时间窗口内检测到的端口扫描次数阈值\n" +
               "# 建议值: 10-20 (根据网络规模调整)\n" +
               "portScanThreshold: 15\n" +
               "\n" +
               "# 暴力破解检测阈值\n" +
               "# 说明: 在时间窗口内检测到的登录失败次数阈值\n" +
               "# 建议值: 5-10 (根据服务类型调整)\n" +
               "bruteForceThreshold: 8\n" +
               "\n" +
               "# DDoS攻击检测阈值\n" +
               "# 说明: 在时间窗口内检测到的DDoS攻击数据包数量阈值\n" +
               "# 建议值: 100-200 (根据带宽调整)\n" +
               "ddosThreshold: 150\n" +
               "\n" +
               "# 时间窗口（毫秒）\n" +
               "# 说明: 统计检测数据的时间窗口长度\n" +
               "# 建议值: 30000-120000 (30秒-2分钟)\n" +
               "timeWindowMs: 60000\n" +
               "\n" +
               "# DNS数据包阈值\n" +
               "# 说明: DNS查询频率阈值\n" +
               "# 建议值: 20-50\n" +
               "dnsPacketThreshold: 30\n" +
               "\n" +
               "# DNS响应大小阈值（字节）\n" +
               "# 说明: DNS响应数据包大小阈值\n" +
               "# 建议值: 1500-3000\n" +
               "dnsResponseSizeThreshold: 2000\n" +
               "\n" +
               "# 大数据包阈值（字节）\n" +
               "# 说明: 大数据包大小阈值\n" +
               "# 建议值: 2000-5000\n" +
               "largePacketSizeThreshold: 3000\n" +
               "\n" +
               "# 数据传输阈值（字节）\n" +
               "# 说明: 数据传输量阈值\n" +
               "# 建议值: 300000-1000000\n" +
               "dataTransferThreshold: 500000\n" +
               "\n" +
               "# 加密数据包阈值\n" +
               "# 说明: 加密数据包数量阈值\n" +
               "# 建议值: 5-15\n" +
               "encryptedPacketThreshold: 10\n" +
               "\n" +
               "# ===============================================\n" +
               "# 2. 检测规则开关配置\n" +
               "# ===============================================\n" +
               "\n" +
               "# 启用端口扫描检测\n" +
               "enablePortScanDetection: true\n" +
               "\n" +
               "# 启用暴力破解检测\n" +
               "enableBruteForceDetection: true\n" +
               "\n" +
               "# 启用DDoS攻击检测\n" +
               "enableDDoSDetection: true\n" +
               "\n" +
               "# 启用反射攻击检测\n" +
               "enableReflectionDetection: true\n" +
               "\n" +
               "# 启用注入攻击检测\n" +
               "enableInjectionDetection: true\n" +
               "\n" +
               "# 启用数据窃取检测\n" +
               "enableDataTheftDetection: true\n" +
               "\n" +
               "# 启用勒索软件检测\n" +
               "enableRansomwareDetection: true\n" +
               "\n" +
               "# ===============================================\n" +
               "# 3. 高级检测配置\n" +
               "# ===============================================\n" +
               "\n" +
               "# 使用高级检测引擎\n" +
               "useAdvancedDetection: true\n" +
               "\n" +
               "# 启用混合检测模式\n" +
               "hybridMode: true\n" +
               "\n" +
               "# 机器学习分类器类型\n" +
               "mlClassifierType: \"J48\"\n" +
               "\n" +
               "# ===============================================\n" +
               "# 4. 自定义规则配置\n" +
               "# ===============================================\n" +
               "\n" +
               "# 自定义规则列表\n" +
               "# 格式说明:\n" +
               "#   - name: 规则名称\n" +
               "#     pattern: 正则表达式模式\n" +
               "#     severity: 威胁级别（low/medium/high/critical）\n" +
               "#     description: 规则描述\n" +
               "#     category: 规则分类\n" +
               "customRules:\n" +
               "  - name: \"SQL注入尝试检测\"\n" +
               "    pattern: \"(?i)(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE).*\\\\bFROM\\\\b.*(?i)(WHERE|ORDER BY|GROUP BY|HAVING|UNION)\"\n" +
               "    severity: \"high\"\n" +
               "    description: \"检测常见的SQL注入攻击模式\"\n" +
               "    category: \"injection\"\n" +
               "  \n" +
               "  - name: \"XSS攻击尝试检测\"\n" +
               "    pattern: \"(?i)<script.*?>.*?</script>|javascript:|onerror=|onload=|onclick=\"\n" +
               "    severity: \"high\"\n" +
               "    description: \"检测跨站脚本攻击模式\"\n" +
               "    category: \"injection\"\n" +
               "  \n" +
               "  - name: \"命令注入尝试检测\"\n" +
               "    pattern: \"(?i)(\\\\|\\\\||\\\\&\\\\&|;|\\\\x0a|\\\\x0d|\\\\$\\(\\\\{|\\\\{)).*(cat|ls|whoami|wget|curl|grep|awk|cut)\"\n" +
               "    severity: \"critical\"\n" +
               "    description: \"检测命令注入攻击模式\"\n" +
               "    category: \"injection\"\n" +
               "  \n" +
               "  - name: \"暴力破解尝试特征\"\n" +
               "    pattern: \"(?i)(Failed|failure|rejected|invalid|authentication error|login error).*(password|credential|username)\"\n" +
               "    severity: \"medium\"\n" +
               "    description: \"检测登录失败相关的日志模式\"\n" +
               "    category: \"brute_force\"\n" +
               "  \n" +
               "  - name: \"敏感文件访问尝试\"\n" +
               "    pattern: \"(?i)(/etc/passwd|/etc/shadow|/proc/self/environ|web.config|wp-config|.htaccess|.git/|.svn/|backup)\"\n" +
               "    severity: \"medium\"\n" +
               "    description: \"检测对敏感文件或目录的访问尝试\"\n" +
               "    category: \"reconnaissance\"\n" +
               "\n" +
               "# ===============================================\n" +
               "# 配置使用说明\n" +
               "# ===============================================\n" +
               "\n" +
               "# 重要提示:\n" +
               "# 1. 修改配置后需要重新加载才能生效\n" +
               "# 2. 建议在生产环境部署前进行充分测试\n" +
               "# 3. 定期备份配置文件\n" +
               "# 4. 根据实际网络环境调整参数\n" +
               "# 5. 监控系统性能，确保检测引擎正常运行\n" +
               "\n" +
               "# 配置版本\n" +
               "configVersion: \"2.0\"\n" +
               "\n" +
               "# 配置描述\n" +
               "configDescription: \"Jshark网络威胁检测配置示例文件\"\n" +
               "\n" +
               "# 适用环境\n" +
               "applicableEnvironments:\n" +
               "  - \"企业网络\"\n" +
               "  - \"数据中心\"\n" +
               "  - \"云环境\"\n" +
               "  - \"混合网络\"\n" +
               "\n" +
               "# 配置维护信息\n" +
               "maintenance:\n" +
               "  lastUpdated: \"" + new java.util.Date().toString().substring(0, 10) + "\"\n" +
               "  maintainer: \"Jshark安全团队\"\n" +
               "  contact: \"security@example.com\"";
    }
    
    private List<String> validateConfigValues(String portScanThreshold, String bruteForceThreshold, String ddosThreshold,
                                            String timeWindowMs, String dnsPacketThreshold, String dnsResponseSizeThreshold,
                                            String largePacketSizeThreshold, String dataTransferThreshold, String encryptedPacketThreshold,
                                            String mlClassifier, boolean enablePortScan, boolean enableBruteForce, boolean enableDDoS,
                                            boolean enableReflection, boolean enableInjection, boolean enableDataTheft, boolean enableRansomware) {
        List<String> errors = new ArrayList<>();
        
        // 验证端口扫描阈值
        if (!isValidInteger(portScanThreshold, 1, 1000)) {
            errors.add("端口扫描阈值必须是1-1000之间的整数");
        }
        
        // 验证暴力破解阈值
        if (!isValidInteger(bruteForceThreshold, 1, 50)) {
            errors.add("暴力破解阈值必须是1-50之间的整数");
        }
        
        // 验证DDoS阈值
        if (!isValidInteger(ddosThreshold, 10, 5000)) {
            errors.add("DDoS攻击阈值必须是10-5000之间的整数");
        }
        
        // 验证时间窗口
        if (!isValidLong(timeWindowMs, 1000, 3600000)) {
            errors.add("时间窗口必须是1000-3600000ms之间的整数");
        }
        
        // 验证DNS包阈值
        if (!isValidInteger(dnsPacketThreshold, 1, 100)) {
            errors.add("DNS包阈值必须是1-100之间的整数");
        }
        
        // 验证DNS响应大小阈值
        if (!isValidInteger(dnsResponseSizeThreshold, 100, 10000)) {
            errors.add("DNS响应大小阈值必须是100-10000之间的整数");
        }
        
        // 验证大数据包大小阈值
        if (!isValidInteger(largePacketSizeThreshold, 1000, 100000)) {
            errors.add("大数据包大小阈值必须是1000-100000之间的整数");
        }
        
        // 验证数据传输阈值
        if (!isValidInteger(dataTransferThreshold, 1000, 1000000)) {
            errors.add("数据传输阈值必须是1000-1000000之间的整数");
        }
        
        // 验证加密包阈值
        if (!isValidInteger(encryptedPacketThreshold, 1, 100)) {
            errors.add("加密包阈值必须是1-100之间的整数");
        }
        
        // 验证ML分类器类型
        if (mlClassifier == null || mlClassifier.trim().isEmpty()) {
            errors.add("机器学习分类器类型不能为空");
        } else {
            String[] validClassifiers = {"J48", "RandomForest", "SVM", "NaiveBayes"};
            boolean valid = false;
            for (String classifier : validClassifiers) {
                if (classifier.equals(mlClassifier)) {
                    valid = true;
                    break;
                }
            }
            if (!valid) {
                errors.add("机器学习分类器类型必须是J48、RandomForest、SVM或NaiveBayes之一");
            }
        }
        
        // 验证至少启用一种检测规则
        if (!enablePortScan && !enableBruteForce && !enableDDoS && !enableReflection && 
            !enableInjection && !enableDataTheft && !enableRansomware) {
            errors.add("必须至少启用一种检测规则");
        }
        
        return errors;
    }
    
    private boolean isValidInteger(String value, int min, int max) {
        try {
            int intValue = Integer.parseInt(value);
            return intValue >= min && intValue <= max;
        } catch (NumberFormatException e) {
            return false;
        }
    }
    
    private boolean isValidLong(String value, long min, long max) {
        try {
            long longValue = Long.parseLong(value);
            return longValue >= min && longValue <= max;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private void applyConfigChanges(String portScanThreshold, String bruteForceThreshold, String ddosThreshold,
                                   String timeWindowMs, String dnsPacketThreshold, String dnsResponseSizeThreshold,
                                   String largePacketSizeThreshold, String dataTransferThreshold, String encryptedPacketThreshold,
                                   boolean enablePortScan, boolean enableBruteForce, boolean enableDDoS,
                                   boolean enableReflection, boolean enableInjection, boolean enableDataTheft,
                                   boolean enableRansomware, boolean useAdvancedDetection, boolean hybridMode, String mlClassifier,
                                   String customRule1, String customRule2, String customRule3, String customRule4, String customRule5) {
        
        // 验证配置值
        List<String> validationErrors = validateConfigValues(
                portScanThreshold, bruteForceThreshold, ddosThreshold, timeWindowMs,
                dnsPacketThreshold, dnsResponseSizeThreshold, largePacketSizeThreshold,
                dataTransferThreshold, encryptedPacketThreshold, mlClassifier,
                enablePortScan, enableBruteForce, enableDDoS, enableReflection,
                enableInjection, enableDataTheft, enableRansomware
        );
        
        if (!validationErrors.isEmpty()) {
            // 显示验证错误
            StringBuilder errorMessage = new StringBuilder("配置验证失败，请修正以下错误：\n\n");
            for (String error : validationErrors) {
                errorMessage.append("• ").append(error).append("\n");
            }
            JOptionPane.showMessageDialog(this, errorMessage.toString(), 
                    "配置验证失败", JOptionPane.ERROR_MESSAGE);
            return;
        }
        
        try {
            // 创建配置对象
            com.Jshark.config.RuleConfiguration config = new com.Jshark.config.RuleConfiguration();
            
            // 设置阈值配置
            config.setPortScanThreshold(Integer.parseInt(portScanThreshold));
            config.setBruteForceThreshold(Integer.parseInt(bruteForceThreshold));
            config.setDdosThreshold(Integer.parseInt(ddosThreshold));
            config.setTimeWindowMs(Long.parseLong(timeWindowMs));
            config.setDnsPacketThreshold(Integer.parseInt(dnsPacketThreshold));
            config.setDnsResponseSizeThreshold(Integer.parseInt(dnsResponseSizeThreshold));
            config.setLargePacketSizeThreshold(Integer.parseInt(largePacketSizeThreshold));
            config.setDataTransferThreshold(Integer.parseInt(dataTransferThreshold));
            config.setEncryptedPacketThreshold(Integer.parseInt(encryptedPacketThreshold));
            
            // 设置检测规则启用状态
            config.setEnablePortScanDetection(enablePortScan);
            config.setEnableBruteForceDetection(enableBruteForce);
            config.setEnableDDoSDetection(enableDDoS);
            config.setEnableReflectionDetection(enableReflection);
            config.setEnableInjectionDetection(enableInjection);
            config.setEnableDataTheftDetection(enableDataTheft);
            config.setEnableRansomwareDetection(enableRansomware);
            
            // 设置高级配置
            config.setUseAdvancedDetection(useAdvancedDetection);
            config.setHybridMode(hybridMode);
            config.setMlClassifierType(mlClassifier);
            
            // 验证配置对象
            List<String> configErrors = ConfigValidator.validateConfig(config);
            if (!configErrors.isEmpty()) {
                StringBuilder errorMessage = new StringBuilder("配置验证失败：\n\n");
                for (String error : configErrors) {
                    errorMessage.append("• ").append(error).append("\n");
                }
                JOptionPane.showMessageDialog(this, errorMessage.toString(), 
                        "配置验证失败", JOptionPane.ERROR_MESSAGE);
                return;
            }
            
            // 应用配置到威胁检测器
            if (threatPredictor != null) {
                threatPredictor.updateConfiguration(config);
                currentConfigLabel.setText("当前配置文件: 内存配置 (已应用)");
            }
            
            // 显示成功消息
            StringBuilder successMessage = new StringBuilder("配置已成功应用！\n\n");
            successMessage.append("端口扫描阈值: ").append(portScanThreshold).append("\n");
            successMessage.append("暴力破解阈值: ").append(bruteForceThreshold).append("\n");
            successMessage.append("DDoS攻击阈值: ").append(ddosThreshold).append("\n");
            successMessage.append("时间窗口: ").append(timeWindowMs).append("ms\n");
            successMessage.append("DNS包阈值: ").append(dnsPacketThreshold).append("\n");
            successMessage.append("启用检测规则: ");
            if (enablePortScan) successMessage.append("端口扫描 ");
            if (enableBruteForce) successMessage.append("暴力破解 ");
            if (enableDDoS) successMessage.append("DDoS ");
            if (enableReflection) successMessage.append("反射攻击 ");
            if (enableInjection) successMessage.append("注入攻击 ");
            if (enableDataTheft) successMessage.append("数据窃取 ");
            if (enableRansomware) successMessage.append("勒索软件 ");
            
            JOptionPane.showMessageDialog(this, successMessage.toString(),
                    "配置应用成功", JOptionPane.INFORMATION_MESSAGE);
                    
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, 
                    "配置应用失败: " + e.getMessage(),
                    "错误", JOptionPane.ERROR_MESSAGE);
        }
    }
    
    private void saveConfigToFile(String portScanThreshold, String bruteForceThreshold, String ddosThreshold,
                                String timeWindowMs, String dnsPacketThreshold, String dnsResponseSizeThreshold,
                                String largePacketSizeThreshold, String dataTransferThreshold, String encryptedPacketThreshold,
                                boolean enablePortScan, boolean enableBruteForce, boolean enableDDoS,
                                boolean enableReflection, boolean enableInjection, boolean enableDataTheft,
                                boolean enableRansomware, boolean useAdvancedDetection, boolean hybridMode, String mlClassifier,
                                String customRule1, String customRule2, String customRule3, String customRule4, String customRule5) {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("保存配置文件");
        fileChooser.setCurrentDirectory(new File("config"));
        fileChooser.setSelectedFile(new File("threat_detection_rules.yaml"));
        
        int result = fileChooser.showSaveDialog(this);
        if (result == JFileChooser.APPROVE_OPTION) {
            File selectedFile = fileChooser.getSelectedFile();
            
            try {
                // 创建YAML配置文件内容
                String configContent = generateYamlConfig(portScanThreshold, bruteForceThreshold,
                        ddosThreshold, timeWindowMs, dnsPacketThreshold, dnsResponseSizeThreshold,
                        largePacketSizeThreshold, dataTransferThreshold, encryptedPacketThreshold,
                        enablePortScan, enableBruteForce, enableDDoS, enableReflection,
                        enableInjection, enableDataTheft, enableRansomware, useAdvancedDetection, 
                        hybridMode, mlClassifier, customRule1, customRule2, customRule3, 
                        customRule4, customRule5);
                
                // 写入文件
                java.nio.file.Files.write(selectedFile.toPath(), configContent.getBytes());
                
                JOptionPane.showMessageDialog(this, 
                        "配置文件已保存: " + selectedFile.getAbsolutePath(),
                        "成功", JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception e) {
                JOptionPane.showMessageDialog(this, 
                        "保存配置文件失败: " + e.getMessage(),
                        "错误", JOptionPane.ERROR_MESSAGE);
            }
        }
    }
    
    private void resetConfigFields(JTextField portScanField, JTextField bruteForceField,
                                  JTextField ddosField, JTextField timeWindowField,
                                  JTextField dnsPacketField, JTextField dnsResponseSizeField,
                                  JTextField largePacketSizeField, JTextField dataTransferField,
                                  JTextField encryptedPacketField, JCheckBox portScanCheckbox,
                                  JCheckBox bruteForceCheckbox, JCheckBox ddosCheckbox,
                                  JCheckBox reflectionCheckbox, JCheckBox injectionCheckbox,
                                  JCheckBox dataTheftCheckbox, JCheckBox ransomwareCheckbox,
                                  JCheckBox advancedDetectionCheckbox, JCheckBox hybridModeCheckbox,
                                  JComboBox<String> mlClassifierCombo, JTextField customRule1Field,
                                  JTextField customRule2Field, JTextField customRule3Field,
                                  JTextField customRule4Field, JTextField customRule5Field) {
        // 重置为默认值
        portScanField.setText("15");
        bruteForceField.setText("8");
        ddosField.setText("150");
        timeWindowField.setText("60000");
        dnsPacketField.setText("20");
        dnsResponseSizeField.setText("512");
        largePacketSizeField.setText("1500");
        dataTransferField.setText("10000");
        encryptedPacketField.setText("10");
        portScanCheckbox.setSelected(true);
        bruteForceCheckbox.setSelected(true);
        ddosCheckbox.setSelected(true);
        reflectionCheckbox.setSelected(false);
        injectionCheckbox.setSelected(false);
        dataTheftCheckbox.setSelected(false);
        ransomwareCheckbox.setSelected(false);
        advancedDetectionCheckbox.setSelected(false);
        hybridModeCheckbox.setSelected(false);
        mlClassifierCombo.setSelectedItem("J48");
        // 重置自定义规则字段
        customRule1Field.setText("");
        customRule2Field.setText("");
        customRule3Field.setText("");
        customRule4Field.setText("");
        customRule5Field.setText("");
    }
    
    private String generateYamlConfig(String portScanThreshold, String bruteForceThreshold,
                                     String ddosThreshold, String timeWindowMs, String dnsPacketThreshold,
                                     String dnsResponseSizeThreshold, String largePacketSizeThreshold,
                                     String dataTransferThreshold, String encryptedPacketThreshold,
                                     boolean enablePortScan, boolean enableBruteForce, boolean enableDDoS,
                                     boolean enableReflection, boolean enableInjection, boolean enableDataTheft,
                                     boolean enableRansomware, boolean useAdvancedDetection, boolean hybridMode, String mlClassifier,
                                     String customRule1, String customRule2, String customRule3, String customRule4, String customRule5) {
        // 生成YAML配置文件内容
        // 构建自定义规则部分
        StringBuilder customRulesBuilder = new StringBuilder();
        if (!customRule1.isEmpty()) {
            customRulesBuilder.append("  - rule: \"").append(customRule1).append("\"\n");
        }
        if (!customRule2.isEmpty()) {
            customRulesBuilder.append("  - rule: \"").append(customRule2).append("\"\n");
        }
        if (!customRule3.isEmpty()) {
            customRulesBuilder.append("  - rule: \"").append(customRule3).append("\"\n");
        }
        if (!customRule4.isEmpty()) {
            customRulesBuilder.append("  - rule: \"").append(customRule4).append("\"\n");
        }
        if (!customRule5.isEmpty()) {
            customRulesBuilder.append("  - rule: \"").append(customRule5).append("\"\n");
        }
        
        String customRulesSection = customRulesBuilder.length() > 0 ? 
            "custom_rules:\n" + customRulesBuilder.toString() : "custom_rules: []\n";
        
        return "# 威胁检测规则配置\n" +
               "# 生成时间: " + new java.util.Date() + "\n\n" +
               "detection_thresholds:\n" +
               "  port_scan_threshold: " + portScanThreshold + "\n" +
               "  brute_force_threshold: " + bruteForceThreshold + "\n" +
               "  ddos_threshold: " + ddosThreshold + "\n" +
               "  time_window_ms: " + timeWindowMs + "\n" +
               "  dns_packet_threshold: " + dnsPacketThreshold + "\n" +
               "  dns_response_size_threshold: " + dnsResponseSizeThreshold + "\n" +
               "  large_packet_size_threshold: " + largePacketSizeThreshold + "\n" +
               "  data_transfer_threshold: " + dataTransferThreshold + "\n" +
               "  encrypted_packet_threshold: " + encryptedPacketThreshold + "\n\n" +
               "rule_enable_flags:\n" +
               "  enable_port_scan_detection: " + enablePortScan + "\n" +
               "  enable_brute_force_detection: " + enableBruteForce + "\n" +
               "  enable_ddos_detection: " + enableDDoS + "\n" +
               "  enable_reflection_detection: " + enableReflection + "\n" +
               "  enable_injection_detection: " + enableInjection + "\n" +
               "  enable_data_theft_detection: " + enableDataTheft + "\n" +
               "  enable_ransomware_detection: " + enableRansomware + "\n\n" +
               "advanced_detection:\n" +
               "  use_advanced_detection: " + useAdvancedDetection + "\n" +
               "  hybrid_mode: " + hybridMode + "\n" +
               "  ml_classifier_type: " + mlClassifier + "\n\n" +
               customRulesSection;
    }
    
    /**
     * 从地址字符串中提取端口号
     */
    private String getPortFromAddress(String address) {
        if (address == null || address.isEmpty()) {
            return "-";
        }
        
        // 检查地址是否包含端口号（格式：IP:端口）
        int lastColonIndex = address.lastIndexOf(':');
        if (lastColonIndex != -1 && lastColonIndex < address.length() - 1) {
            String portPart = address.substring(lastColonIndex + 1);
            // 检查端口部分是否为数字
            if (portPart.matches("\\d+")) {
                return portPart;
            }
        }
        
        return "-";
    }
    
    /**
     * 格式化时间戳为可读格式
     */
    private String formatTimestamp(long timestamp) {
        if (timestamp == Long.MAX_VALUE || timestamp == Long.MIN_VALUE) {
            return "-";
        }
        
        // 使用SimpleDateFormat格式化时间戳
        java.text.SimpleDateFormat sdf = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");
        return sdf.format(new java.util.Date(timestamp));
    }
    
    /**
     * 显示安全监控窗口
     */
    private void showSecurityMonitor() {
        try {
            // 创建安全监控面板
            SecurityMonitorPanel securityMonitorPanel = new SecurityMonitorPanel(packetProcessor);
            
            // 创建安全监控窗口
            JFrame securityMonitorFrame = new JFrame("安全监控 - JShark");
            securityMonitorFrame.setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
            securityMonitorFrame.setSize(1200, 800);
            securityMonitorFrame.setLocationRelativeTo(this);
            
            // 添加安全监控面板到窗口
            securityMonitorFrame.add(securityMonitorPanel);
            
            // 显示窗口
            securityMonitorFrame.setVisible(true);
            
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, 
                    "安全监控初始化失败: " + e.getMessage(),
                    "错误", JOptionPane.ERROR_MESSAGE);
            e.printStackTrace();
        }
    }
    
    /**
     * 显示流量图窗口
     */
    private void showFlowGraph() {
        try {
            // 创建流量图面板
            FlowGraphPanel flowGraphPanel = new FlowGraphPanel(packetProcessor.getFlowGraphManager());
            
            // 创建流量图窗口
            JFrame flowGraphFrame = new JFrame("流量图 - JShark");
            flowGraphFrame.setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
            flowGraphFrame.setSize(1000, 700);
            flowGraphFrame.setLocationRelativeTo(this);
            
            // 添加流量图面板到窗口
            flowGraphFrame.add(flowGraphPanel);
            
            // 显示窗口
            flowGraphFrame.setVisible(true);
            
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, 
                    "流量图初始化失败: " + e.getMessage(),
                    "错误", JOptionPane.ERROR_MESSAGE);
            e.printStackTrace();
        }
    }   
    // 所有主题相关代码已完全移除
    /**
     * 应用程序主入口方法
     */
    public static void main(String[] args) {
        // 设置系统外观为系统默认外观
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception e) {
            System.err.println("设置系统外观失败: " + e.getMessage());
        }
        
        // 在事件调度线程中创建和显示GUI
        SwingUtilities.invokeLater(() -> {
            JFshark frame = new JFshark();
            frame.setVisible(true);
        });
    }
}