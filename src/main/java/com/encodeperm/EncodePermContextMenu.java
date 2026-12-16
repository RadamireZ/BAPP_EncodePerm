package com.encodeperm;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Adds "Send request to EncodePerm" to Burp context menus. The whole request is loaded into the
 * EncodePerm tab; if the user had a selection in the request, that selection is pre-wrapped in
 * {@code <encodeperm>..</encodeperm>} tags so it is ready to attack.
 */
public class EncodePermContextMenu implements ContextMenuItemsProvider {

    private final MontoyaApi api;
    private final EncodePermTab tab;

    public EncodePermContextMenu(MontoyaApi api, EncodePermTab tab) {
        this.api = api;
        this.tab = tab;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        HttpRequest request = selectedRequest(event);
        if (request == null) {
            return null;
        }

        List<Component> items = new ArrayList<>();
        JMenuItem send = new JMenuItem("Send request to EncodePerm");
        send.addActionListener(e -> {
            String raw = request.toString();
            String marked = wrapSelection(raw, event);
            tab.loadRequest(request, marked);
        });
        items.add(send);
        return items;
    }

    /** The request under the cursor: from the message editor, or the first selected row. */
    private HttpRequest selectedRequest(ContextMenuEvent event) {
        Optional<MessageEditorHttpRequestResponse> editor = event.messageEditorRequestResponse();
        if (editor.isPresent()) {
            HttpRequestResponse rr = editor.get().requestResponse();
            if (rr != null && rr.request() != null) {
                return rr.request();
            }
        }
        List<HttpRequestResponse> selected = event.selectedRequestResponses();
        if (selected != null && !selected.isEmpty() && selected.get(0).request() != null) {
            return selected.get(0).request();
        }
        return null;
    }

    /**
     * If the context event carries a request selection, wrap exactly those bytes of the raw request
     * in the EncodePerm tags. Otherwise return the raw request unchanged.
     */
    private String wrapSelection(String raw, ContextMenuEvent event) {
        Optional<MessageEditorHttpRequestResponse> editor = event.messageEditorRequestResponse();
        if (editor.isEmpty()) {
            return raw;
        }
        MessageEditorHttpRequestResponse msg = editor.get();
        if (msg.selectionContext() != MessageEditorHttpRequestResponse.SelectionContext.REQUEST) {
            return raw;
        }
        Optional<Range> range = msg.selectionOffsets();
        if (range.isEmpty()) {
            return raw;
        }
        // Work on the request bytes so offsets line up, then decode back to a string.
        byte[] bytes = msg.requestResponse().request().toByteArray().getBytes();
        int start = range.get().startIndexInclusive();
        int end = Math.min(range.get().endIndexExclusive(), bytes.length);
        if (start < 0 || start >= end) {
            return raw;
        }
        String s = new String(bytes, StandardCharsets.ISO_8859_1);
        return s.substring(0, start) + RequestVariantEngine.OPEN_TAG + s.substring(start, end)
                + RequestVariantEngine.CLOSE_TAG + s.substring(end);
    }
}
