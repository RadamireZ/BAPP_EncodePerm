package com.encodeperm;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

/**
 * Entry point for the EncodePerm Burp Suite extension.
 *
 * <p>EncodePerm is an encoding/permutation helper in the spirit of Hackvertor: it takes a payload
 * and generates many encoded variants (URL, HTML entity, unicode, Base64, ...) and permutations
 * that mix encodings across characters, which is useful for testing input filters and WAFs during
 * authorised security assessments.
 */
public class EncodePermExtension implements BurpExtension {

    public static final String NAME = "EncodePerm";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);

        EncodePermTab tab = new EncodePermTab(api);
        api.userInterface().registerSuiteTab(NAME, tab);
        api.userInterface().registerContextMenuItemsProvider(new EncodePermContextMenu(api, tab));

        api.logging().logToOutput(NAME + " loaded. Open the \"" + NAME
                + "\" tab or right-click a selection and choose \"Send selection to " + NAME + "\".");
    }
}
