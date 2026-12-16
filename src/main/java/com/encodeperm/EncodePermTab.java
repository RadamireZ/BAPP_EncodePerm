package com.encodeperm;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import com.encodeperm.Encoders.CharEncoder;
import com.encodeperm.Encoders.Named;
import com.encodeperm.Encoders.StringEncoder;
import com.encodeperm.RequestVariantEngine.Result;
import com.encodeperm.RequestVariantEngine.Variant;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.ButtonGroup;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * The "EncodePerm" Suite tab. Workflow (Intruder-style):
 * <ol>
 *   <li>A request arrives here from the context menu (or is pasted/typed).</li>
 *   <li>The tester wraps the character(s) to attack in {@code <encodeperm>..</encodeperm>} tags.</li>
 *   <li>EncodePerm generates the original request plus every encoding permutation of the marked
 *       characters.</li>
 *   <li>Each variant is sent; results appear in a table with status/length, and the selected row's
 *       request and response are shown in Burp editors.</li>
 * </ol>
 */
public class EncodePermTab extends JPanel {

    private final MontoyaApi api;

    private final JTextField hostField = new JTextField(18);
    private final JTextField portField = new JTextField(5);
    private final JCheckBox httpsBox = new JCheckBox("HTTPS", true);
    private final JCheckBox updateCLBox = new JCheckBox("Update Content-Length", true);
    private final JCheckBox caseBox =
            new JCheckBox("Case permutations (a/A for marked letters)", false);
    private final JCheckBox urlRepeatBox = new JCheckBox("URL encode x", true);
    private final JSpinner urlRepeatSpinner = new JSpinner(new SpinnerNumberModel(2, 1, 12, 1));
    private final JSpinner maxPermSpinner =
            new JSpinner(new SpinnerNumberModel(RequestVariantEngine.VARIANT_CAP, 1, 5_000_000, 500));

    private final JTextArea requestArea = new JTextArea(14, 72);
    private final List<JCheckBox> charBoxes = new ArrayList<>();
    private final List<JCheckBox> regionBoxes = new ArrayList<>();

    private final ResultsModel resultsModel = new ResultsModel();
    private final JTable resultsTable = new JTable(resultsModel);
    private final HttpRequestEditor requestViewer;
    private final HttpResponseEditor responseViewer;
    private final JLabel status = new JLabel("Ready. Send a request here, mark a character, then Start attack.");

    private final JButton startButton = new JButton("Start attack");
    private final JButton stopButton = new JButton("Stop");

    private volatile boolean cancelled = false;
    private Thread attackThread;

    public EncodePermTab(MontoyaApi api) {
        super(new BorderLayout(8, 8));
        this.api = api;
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        this.requestViewer = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        this.responseViewer = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, buildEditor(), buildResults());
        split.setResizeWeight(0.5);
        add(split, BorderLayout.CENTER);
        add(status, BorderLayout.SOUTH);

        requestArea.setText("Right-click a request in Burp and choose \"Send request to EncodePerm\",\n"
                + "or paste a raw HTTP request here and wrap a character like: "
                + RequestVariantEngine.OPEN_TAG + "A" + RequestVariantEngine.CLOSE_TAG);
    }

    // ---- top half: request template + encoders + controls ------------------

    private JPanel buildEditor() {
        JPanel p = new JPanel(new BorderLayout(6, 6));

        JPanel target = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        target.add(new JLabel("Host:"));
        target.add(hostField);
        target.add(new JLabel("Port:"));
        target.add(portField);
        target.add(httpsBox);
        target.add(updateCLBox);
        target.add(caseBox);
        target.add(urlRepeatBox);
        target.add(urlRepeatSpinner);
        target.add(new JLabel("Max permutations:"));
        target.add(maxPermSpinner);
        p.add(target, BorderLayout.NORTH);

        requestArea.setFont(new java.awt.Font("monospaced", java.awt.Font.PLAIN, 12));
        JPanel reqPanel = new JPanel(new BorderLayout(4, 4));
        JPanel reqHeader = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        reqHeader.add(new JLabel("Request template (mark chars with "
                + RequestVariantEngine.OPEN_TAG + "..." + RequestVariantEngine.CLOSE_TAG + "):"));
        JButton wrap = new JButton("Wrap selection");
        wrap.setToolTipText("Wrap the selected text in the editor with the EncodePerm tags.");
        wrap.addActionListener(e -> wrapSelection());
        reqHeader.add(wrap);
        reqPanel.add(reqHeader, BorderLayout.NORTH);
        reqPanel.add(new JScrollPane(requestArea), BorderLayout.CENTER);

        JSplitPane mid = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqPanel, buildEncoderPanel());
        mid.setResizeWeight(0.7);
        p.add(mid, BorderLayout.CENTER);

        p.add(buildControls(), BorderLayout.SOUTH);
        return p;
    }

    private JPanel buildEncoderPanel() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        List<String> defaultOn = List.of("url_upper", "html_dec", "html_hex",
                "unicode_u", "html_dec_pad");
        // Render one titled section per encoder group, in a fixed order.
        String[][] groups = {
                {"single", "Single-layer encoders"},
                {"double", "Double-layer encoders (stacked)"},
                {"space", "Space substitutions"},
                {"alt", "Alternative / Unicode"},
                {"insert", "Zero-width / combining (appended)"},
        };
        for (String[] g : groups) {
            JPanel section = new JPanel();
            section.setLayout(new BoxLayout(section, BoxLayout.Y_AXIS));
            section.setBorder(BorderFactory.createTitledBorder(g[1]));
            section.setAlignmentX(LEFT_ALIGNMENT);
            for (Named<CharEncoder> e : Encoders.charEncoders()) {
                if (!e.group.equals(g[0])) {
                    continue;
                }
                JCheckBox cb = new JCheckBox(e.label, defaultOn.contains(e.id));
                cb.putClientProperty("id", e.id);
                charBoxes.add(cb);
                section.add(cb);
            }
            p.add(section);
        }
        // Whole-region encoders (replace the entire marked text, not per character).
        JPanel region = new JPanel();
        region.setLayout(new BoxLayout(region, BoxLayout.Y_AXIS));
        region.setBorder(BorderFactory.createTitledBorder("Whole-region (replace entire marked text)"));
        region.setAlignmentX(LEFT_ALIGNMENT);
        for (Named<StringEncoder> e : Encoders.stringEncoders()) {
            JCheckBox cb = new JCheckBox(e.label, false);
            cb.putClientProperty("id", e.id);
            regionBoxes.add(cb);
            region.add(cb);
        }
        p.add(region);

        JPanel buttons = new JPanel(new GridLayout(1, 2, 4, 0));
        JButton all = new JButton("All");
        JButton none = new JButton("None");
        all.addActionListener(e -> charBoxes.forEach(b -> b.setSelected(true)));
        none.addActionListener(e -> charBoxes.forEach(b -> b.setSelected(false)));
        buttons.add(all);
        buttons.add(none);

        JPanel wrap = new JPanel(new BorderLayout());
        wrap.add(new JScrollPane(p), BorderLayout.CENTER);
        wrap.add(buttons, BorderLayout.SOUTH);
        return wrap;
    }

    private JPanel buildControls() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        JButton preview = new JButton("Preview payloads");
        preview.addActionListener(e -> preview());
        startButton.addActionListener(e -> startAttack());
        stopButton.addActionListener(e -> cancelled = true);
        stopButton.setEnabled(false);
        JButton clear = new JButton("Clear results");
        clear.addActionListener(e -> {
            resultsModel.clear();
            responseViewer.setResponse(HttpResponse.httpResponse(ByteArray.byteArray(new byte[0])));
        });
        p.add(preview);
        p.add(startButton);
        p.add(stopButton);
        p.add(clear);
        return p;
    }

    // ---- bottom half: results table + viewers ------------------------------

    private JPanel buildResults() {
        JPanel p = new JPanel(new BorderLayout(4, 4));
        resultsTable.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        resultsTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showSelectedRow();
            }
        });

        JSplitPane viewers = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                requestViewer.uiComponent(), responseViewer.uiComponent());
        viewers.setResizeWeight(0.5);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(resultsTable), viewers);
        split.setResizeWeight(0.4);
        p.add(split, BorderLayout.CENTER);
        return p;
    }

    // ---- context-menu entry point -----------------------------------------

    /** Load a request (and its target) sent from the context menu. */
    public void loadRequest(HttpRequest request, String rawWithTags) {
        SwingUtilities.invokeLater(() -> {
            HttpService svc = request.httpService();
            if (svc != null) {
                hostField.setText(svc.host());
                portField.setText(String.valueOf(svc.port()));
                httpsBox.setSelected(svc.secure());
            }
            requestArea.setText(rawWithTags);
            requestArea.setCaretPosition(0);
            status.setText("Request loaded. Mark a character with the tags and press Start attack.");
        });
    }

    private void wrapSelection() {
        String sel = requestArea.getSelectedText();
        if (sel == null || sel.isEmpty()) {
            status.setText("Select the character(s) to attack in the request first.");
            return;
        }
        int start = requestArea.getSelectionStart();
        int end = requestArea.getSelectionEnd();
        String text = requestArea.getText();
        requestArea.setText(text.substring(0, start) + RequestVariantEngine.OPEN_TAG + sel
                + RequestVariantEngine.CLOSE_TAG + text.substring(end));
    }

    // ---- generation --------------------------------------------------------

    private List<Named<CharEncoder>> selectedEncoders() {
        List<Named<CharEncoder>> list = new ArrayList<>();
        for (Named<CharEncoder> e : Encoders.charEncoders()) {
            for (JCheckBox cb : charBoxes) {
                if (cb.isSelected() && e.id.equals(cb.getClientProperty("id"))) {
                    list.add(e);
                }
            }
        }
        if (urlRepeatBox.isSelected()) {
            int n = (Integer) urlRepeatSpinner.getValue();
            list.add(new Named<>("double", "url_x" + n, "URL x" + n, Encoders.urlTimes(n)));
        }
        return list;
    }

    private List<Named<StringEncoder>> selectedRegionEncoders() {
        List<Named<StringEncoder>> list = new ArrayList<>();
        for (Named<StringEncoder> e : Encoders.stringEncoders()) {
            for (JCheckBox cb : regionBoxes) {
                if (cb.isSelected() && e.id.equals(cb.getClientProperty("id"))) {
                    list.add(e);
                }
            }
        }
        return list;
    }

    /** How much of each request/response to keep in memory during an attack. */
    private enum StorageMode {
        FULL("requests + responses"),
        RESPONSES("responses only"),
        REQUESTS("requests only"),
        NONE("memory-free (status + size only)");

        final String label;

        StorageMode(String label) {
            this.label = label;
        }
    }

    private static final int PREVIEW_LIMIT = 5_000;
    private static final int UI_BATCH = 200;

    /** Validate the template and selected options; returns null (and sets status) if not ready. */
    private boolean checkReady() {
        if (!RequestVariantEngine.hasMarker(requestArea.getText())) {
            status.setText("No marker found. Wrap the character(s) to attack in "
                    + RequestVariantEngine.OPEN_TAG + "..." + RequestVariantEngine.CLOSE_TAG + ".");
            return false;
        }
        if (selectedEncoders().isEmpty() && !caseBox.isSelected()
                && selectedRegionEncoders().isEmpty()) {
            status.setText("Select at least one encoder (char, whole-region, or Case permutations).");
            return false;
        }
        return true;
    }

    private void preview() {
        if (!checkReady()) {
            return;
        }
        int cap = Math.min((Integer) maxPermSpinner.getValue(), PREVIEW_LIMIT);
        Result r = RequestVariantEngine.generate(requestArea.getText(), selectedEncoders(),
                caseBox.isSelected(), cap);
        List<Variant> all = new ArrayList<>(r.variants);
        all.addAll(RequestVariantEngine.wholeRegion(requestArea.getText(), selectedRegionEncoders()));
        resultsModel.setVariants(all);
        status.setText(all.size() + " request(s), " + r.slotCount + " marked char(s)"
                + " — preview only (up to " + PREVIEW_LIMIT + "), not sent.");
    }

    private String statusFor(Result r) {
        String msg = r.produced + " request(s), " + r.slotCount + " marked char(s)";
        if (r.slotCount > 0) {
            msg += ", ~" + (r.totalCombinations == Long.MAX_VALUE ? "a huge number" : r.totalCombinations)
                    + " combinations";
        }
        if (r.truncated) {
            msg += " (capped)";
        }
        return msg;
    }

    // ---- attack ------------------------------------------------------------

    private HttpService buildService() {
        String host = hostField.getText().trim();
        if (host.isEmpty()) {
            return null;
        }
        boolean secure = httpsBox.isSelected();
        int port;
        try {
            port = Integer.parseInt(portField.getText().trim());
        } catch (NumberFormatException ex) {
            port = secure ? 443 : 80;
        }
        return HttpService.httpService(host, port, secure);
    }

    /** Intruder-style prompt: ask what to keep in memory. Returns null if the user cancels. */
    private StorageMode askStorageMode(long total, int cap) {
        String est;
        if (total == Long.MAX_VALUE) {
            est = "a very large number of";
        } else {
            long capped = Math.min(total + 1, cap); // +1 for the original row
            est = capped + (total + 1 > cap ? " (capped from ~" + total + ")" : "") + "";
        }
        JPanel panel = new JPanel(new GridLayout(0, 1, 0, 2));
        panel.add(new JLabel("About to send up to " + est + " requests."));
        panel.add(new JLabel("What should EncodePerm keep in memory? (less = safer for big runs)"));
        JRadioButton full = new JRadioButton("Requests + responses (full detail, most memory)", true);
        JRadioButton resp = new JRadioButton("Responses only");
        JRadioButton req = new JRadioButton("Requests only");
        JRadioButton none = new JRadioButton("Memory-free: status + size only (nothing stored)");
        ButtonGroup bg = new ButtonGroup();
        for (JRadioButton b : new JRadioButton[]{full, resp, req, none}) {
            bg.add(b);
            panel.add(b);
        }
        int res = JOptionPane.showConfirmDialog(this, panel, "EncodePerm — start attack",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE);
        if (res != JOptionPane.OK_OPTION) {
            return null;
        }
        if (resp.isSelected()) {
            return StorageMode.RESPONSES;
        }
        if (req.isSelected()) {
            return StorageMode.REQUESTS;
        }
        if (none.isSelected()) {
            return StorageMode.NONE;
        }
        return StorageMode.FULL;
    }

    private void startAttack() {
        if (attackThread != null && attackThread.isAlive()) {
            return;
        }
        if (!checkReady()) {
            return;
        }
        final HttpService service = buildService();
        if (service == null) {
            status.setText("Set a target Host before starting the attack.");
            return;
        }
        final String template = requestArea.getText();
        final List<Named<CharEncoder>> encoders = selectedEncoders();
        final List<Named<StringEncoder>> regionEncoders = selectedRegionEncoders();
        final boolean casePerm = caseBox.isSelected();
        final int cap = (Integer) maxPermSpinner.getValue();

        Result est = RequestVariantEngine.estimate(template, encoders, casePerm);
        final StorageMode mode = askStorageMode(est.totalCombinations, cap);
        if (mode == null) {
            status.setText("Attack cancelled.");
            return;
        }

        resultsModel.clear();
        cancelled = false;
        startButton.setEnabled(false);
        stopButton.setEnabled(true);
        final boolean updateCL = updateCLBox.isSelected();

        attackThread = new Thread(
                () -> runAttack(service, updateCL, mode, template, encoders, regionEncoders, casePerm, cap),
                "encodeperm-attack");
        attackThread.setDaemon(true);
        attackThread.start();
    }

    private void runAttack(HttpService service, boolean updateCL, StorageMode mode, String template,
                           List<Named<CharEncoder>> encoders, List<Named<StringEncoder>> regionEncoders,
                           boolean casePerm, int cap) {
        final List<Row> buffer = new ArrayList<>();
        final long[] lastFlush = {System.currentTimeMillis()};
        final int[] sent = {0};
        try {
            // De-duplicate only when we are storing anyway; memory-free skips the dedup set.
            boolean dedup = mode != StorageMode.NONE;
            RequestVariantEngine.stream(template, encoders, casePerm, cap, dedup,
                    (idx, v) -> {
                        if (cancelled) {
                            return false;
                        }
                        recordRow(buffer, sendVariant(service, updateCL, mode, v), sent, lastFlush);
                        return !cancelled;
                    });
            // Whole-region variants (replace the entire marked text), sent after the permutations.
            for (Variant v : RequestVariantEngine.wholeRegion(template, regionEncoders)) {
                if (cancelled) {
                    break;
                }
                recordRow(buffer, sendVariant(service, updateCL, mode, v), sent, lastFlush);
            }
        } finally {
            flushRows(buffer);
            final int done = sent[0];
            SwingUtilities.invokeLater(() -> {
                startButton.setEnabled(true);
                stopButton.setEnabled(false);
                status.setText((cancelled ? "Stopped. " : "Done. ")
                        + done + " request(s) sent, kept: " + mode.label);
            });
        }
    }

    /** Send one variant and build its result row, honouring the storage mode. */
    private Row sendVariant(HttpService service, boolean updateCL, StorageMode mode, Variant v) {
        Row row = new Row(v);
        try {
            HttpRequest request = buildRequest(service, v.request, updateCL);
            long t0 = System.nanoTime();
            HttpRequestResponse rr = api.http().sendRequest(request);
            row.timeMs = (System.nanoTime() - t0) / 1_000_000L;
            HttpResponse resp = rr.response();
            row.status = resp == null ? -1 : (resp.statusCode() & 0xFFFF);
            row.length = resp == null ? 0 : resp.toByteArray().length();
            if (mode == StorageMode.FULL || mode == StorageMode.REQUESTS) {
                row.request = request;
            }
            if (mode == StorageMode.FULL || mode == StorageMode.RESPONSES) {
                row.response = resp;
            }
        } catch (Exception ex) {
            row.status = -1;
            row.error = ex.getMessage();
        }
        return row;
    }

    /** Buffer a completed row and flush to the table periodically (attack thread). */
    private void recordRow(List<Row> buffer, Row row, int[] sent, long[] lastFlush) {
        buffer.add(row);
        sent[0]++;
        long now = System.currentTimeMillis();
        if (buffer.size() >= UI_BATCH || now - lastFlush[0] > 250) {
            flushRows(buffer);
            lastFlush[0] = now;
            final int done = sent[0];
            SwingUtilities.invokeLater(() ->
                    status.setText("Sent " + done + (cancelled ? " (stopping)" : "") + " ..."));
        }
    }

    /** Move the attack thread's buffered rows into the table model on the EDT. */
    private void flushRows(List<Row> buffer) {
        if (buffer.isEmpty()) {
            return;
        }
        List<Row> batch = new ArrayList<>(buffer);
        buffer.clear();
        SwingUtilities.invokeLater(() -> resultsModel.addBatch(batch));
    }

    private HttpRequest buildRequest(HttpService service, String raw, boolean updateCL) {
        byte[] bytes = raw.getBytes(StandardCharsets.ISO_8859_1);
        HttpRequest request = HttpRequest.httpRequest(service, ByteArray.byteArray(bytes));
        if (updateCL && request.bodyOffset() < bytes.length) {
            // Recompute Content-Length to match the (possibly re-encoded) body.
            request = request.withBody(request.body());
        }
        return request;
    }

    // ---- selection display -------------------------------------------------

    private void showSelectedRow() {
        int row = resultsTable.getSelectedRow();
        if (row < 0) {
            return;
        }
        HttpRequest req = resultsModel.requestAt(row);
        HttpResponse resp = resultsModel.responseAt(row);
        if (req != null) {
            requestViewer.setRequest(req);
        }
        responseViewer.setResponse(resp != null ? resp
                : HttpResponse.httpResponse(ByteArray.byteArray(new byte[0])));
    }

    // ---- table model -------------------------------------------------------

    private static final class Row {
        final Variant variant;
        HttpRequest request;
        HttpResponse response;
        int status = 0;   // 0 = not sent yet
        int length;
        long timeMs;
        String error = "";

        Row(Variant v) {
            this.variant = v;
        }
    }

    private static final class ResultsModel extends AbstractTableModel {
        private final String[] cols = {"#", "Payload", "Status", "Length", "Time (ms)", "Error"};
        private final List<Row> rows = new ArrayList<>();

        void clear() {
            rows.clear();
            fireTableDataChanged();
        }

        void setVariants(List<Variant> variants) {
            rows.clear();
            for (Variant v : variants) {
                rows.add(new Row(v));
            }
            fireTableDataChanged();
        }

        void addBatch(List<Row> batch) {
            if (batch.isEmpty()) {
                return;
            }
            int from = rows.size();
            rows.addAll(batch);
            fireTableRowsInserted(from, rows.size() - 1);
        }

        HttpRequest requestAt(int row) {
            return (row >= 0 && row < rows.size()) ? rows.get(row).request : null;
        }

        HttpResponse responseAt(int row) {
            return (row >= 0 && row < rows.size()) ? rows.get(row).response : null;
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int c) {
            return cols[c];
        }

        @Override
        public Object getValueAt(int r, int c) {
            Row row = rows.get(r);
            switch (c) {
                case 0: return r;
                case 1: return row.variant.original ? "(original)" : abbreviate(row.variant.payloadLabel);
                case 2: return row.status == 0 ? "" : (row.status < 0 ? "ERR" : String.valueOf(row.status));
                case 3: return row.status <= 0 ? "" : String.valueOf(row.length);
                case 4: return row.status <= 0 ? "" : String.valueOf(row.timeMs);
                case 5: return row.error;
                default: return "";
            }
        }

        private static String abbreviate(String s) {
            s = s.replace("\r", "").replace("\n", " ");
            return s.length() > 120 ? s.substring(0, 117) + "..." : s;
        }
    }
}
