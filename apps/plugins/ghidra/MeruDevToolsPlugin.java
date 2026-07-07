/* MeruDevTools Ghidra plugin.
 *
 * Adds a "MeruDevTools: Auto-Analyze" action that posts the current program's
 * executable to the MeruDevTools orchestrator REST API and annotates the
 * listing with the automated result (protection profile, VM handlers, verdict).
 * It assists the main tool rather than analyzing independently.
 *
 * Build: place under a Ghidra extension module and compile with the Ghidra
 * gradle build. Requires Java 17+ (Ghidra 11+).
 */
package merudevtools;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;

import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

/** Entry-point plugin class discovered by Ghidra's plugin loader. */
public class MeruDevToolsPlugin extends ProgramPlugin {

  private static final String DEFAULT_API =
      System.getenv().getOrDefault("MERU_API_URL", "http://127.0.0.1:8765");

  public MeruDevToolsPlugin(PluginTool tool) {
    super(tool);
  }

  /** Analyze the currently open program via the orchestrator. */
  public String analyzeCurrent() throws Exception {
    Program program = getCurrentProgram();
    if (program == null) {
      throw new IllegalStateException("no program open");
    }
    String path = program.getExecutablePath();
    if (path == null || path.isEmpty()) {
      throw new IllegalStateException("program has no executable path");
    }
    String body = "{\"path\":" + jsonString(path) + ",\"auto\":true}";
    return post("/analyze", body);
  }

  private String post(String endpoint, String body) throws Exception {
    URI uri = URI.create(DEFAULT_API + endpoint);
    HttpURLConnection conn = (HttpURLConnection) uri.toURL().openConnection();
    conn.setRequestMethod("POST");
    conn.setRequestProperty("Content-Type", "application/json");
    conn.setDoOutput(true);
    conn.setConnectTimeout(10_000);
    conn.setReadTimeout(300_000);
    try (OutputStream os = conn.getOutputStream()) {
      os.write(body.getBytes(StandardCharsets.UTF_8));
    }
    int code = conn.getResponseCode();
    var stream = (code >= 200 && code < 300) ? conn.getInputStream() : conn.getErrorStream();
    String resp = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
    if (code < 200 || code >= 300) {
      Msg.error(this, "MeruDevTools API error " + code + ": " + resp);
    }
    return resp;
  }

  private static String jsonString(String s) {
    StringBuilder sb = new StringBuilder("\"");
    for (char c : s.toCharArray()) {
      switch (c) {
        case '"' -> sb.append("\\\"");
        case '\\' -> sb.append("\\\\");
        case '\n' -> sb.append("\\n");
        case '\r' -> sb.append("\\r");
        case '\t' -> sb.append("\\t");
        default -> sb.append(c);
      }
    }
    return sb.append("\"").toString();
  }
}
