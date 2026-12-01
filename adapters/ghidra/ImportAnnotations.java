// Ghidra 12.2 headless script: import Unbin interop annotations (renames, plate comments, bookmarks)
// from a unbin.ghidra-interop.v1 JSON file.
// Arguments: input interop JSON path.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class ImportAnnotations extends GhidraScript {
    public static final String EXPECTED_SCHEMA = "unbin.ghidra-interop.v1";

    public static final class ParsedBookmark {
        public final String address;
        public final String category;
        public final String comment;
        public final String source;

        public ParsedBookmark(String address, String category, String comment, String source) {
            this.address = address;
            this.category = category;
            this.comment = comment;
            this.source = source;
        }
    }

    public static final class ParsedFunction {
        public final String entryAddress;
        public final String renamedName;
        public final List<String> comments;
        public final List<ParsedBookmark> bookmarks;

        public ParsedFunction(
            String entryAddress,
            String renamedName,
            List<String> comments,
            List<ParsedBookmark> bookmarks
        ) {
            this.entryAddress = entryAddress;
            this.renamedName = renamedName;
            this.comments = comments;
            this.bookmarks = bookmarks;
        }
    }

    public static final class ParsedExchange {
        public final String schemaVersion;
        public final String targetSHA256;
        public final List<ParsedFunction> functions;

        public ParsedExchange(String schemaVersion, String targetSHA256, List<ParsedFunction> functions) {
            this.schemaVersion = schemaVersion;
            this.targetSHA256 = targetSHA256;
            this.functions = functions;
        }
    }

    /**
     * Minimal recursive-descent JSON parser with full balanced-brace, nested array/object,
     * and string-escape awareness so nested parameters, bookmarks, and evidence_links never
     * truncate or hide outer function records.
     */
    static final class JsonParser {
        private final String src;
        private int pos = 0;

        JsonParser(String src) {
            this.src = src;
        }

        Object parse() {
            skipWhitespace();
            Object value = parseValue();
            skipWhitespace();
            if (pos < src.length()) {
                throw new IllegalArgumentException("Unexpected trailing JSON content at index " + pos);
            }
            return value;
        }

        private void skipWhitespace() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private Object parseValue() {
            skipWhitespace();
            if (pos >= src.length()) {
                throw new IllegalArgumentException("Unexpected end of JSON at index " + pos);
            }
            char c = src.charAt(pos);
            if (c == '{') return parseObject();
            if (c == '[') return parseArray();
            if (c == '"') return parseString();
            if (c == 't') return parseLiteral("true", Boolean.TRUE);
            if (c == 'f') return parseLiteral("false", Boolean.FALSE);
            if (c == 'n') return parseLiteral("null", null);
            if (c == '-' || (c >= '0' && c <= '9')) return parseNumber();
            throw new IllegalArgumentException("Unexpected JSON character '" + c + "' at index " + pos);
        }

        private Map<String, Object> parseObject() {
            expect('{');
            Map<String, Object> map = new LinkedHashMap<>();
            skipWhitespace();
            if (peek('}')) {
                pos++;
                return map;
            }
            while (true) {
                skipWhitespace();
                String key = parseString();
                skipWhitespace();
                expect(':');
                Object val = parseValue();
                map.put(key, val);
                skipWhitespace();
                if (peek(',')) {
                    pos++;
                } else if (peek('}')) {
                    pos++;
                    break;
                } else {
                    throw new IllegalArgumentException("Expected ',' or '}' in JSON object at index " + pos);
                }
            }
            return map;
        }

        private List<Object> parseArray() {
            expect('[');
            List<Object> list = new ArrayList<>();
            skipWhitespace();
            if (peek(']')) {
                pos++;
                return list;
            }
            while (true) {
                Object val = parseValue();
                list.add(val);
                skipWhitespace();
                if (peek(',')) {
                    pos++;
                } else if (peek(']')) {
                    pos++;
                    break;
                } else {
                    throw new IllegalArgumentException("Expected ',' or ']' in JSON array at index " + pos);
                }
            }
            return list;
        }

        private String parseString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated escape sequence at end of JSON");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            if (pos + 4 > src.length()) {
                                throw new IllegalArgumentException("Invalid \\u escape at index " + pos);
                            }
                            String hex = src.substring(pos, pos + 4);
                            pos += 4;
                            sb.append((char) Integer.parseInt(hex, 16));
                            break;
                        default:
                            throw new IllegalArgumentException("Unsupported JSON escape '\\" + esc + "' at index " + pos);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        private Object parseLiteral(String literal, Object value) {
            if (!src.startsWith(literal, pos)) {
                throw new IllegalArgumentException("Invalid JSON literal at index " + pos);
            }
            pos += literal.length();
            return value;
        }

        private Number parseNumber() {
            int start = pos;
            if (peek('-')) pos++;
            if (pos >= src.length() || src.charAt(pos) < '0' || src.charAt(pos) > '9') {
                throw new IllegalArgumentException("Invalid JSON number at index " + pos);
            }
            while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') pos++;
            boolean isFloat = false;
            if (peek('.')) {
                isFloat = true;
                pos++;
                if (pos >= src.length() || src.charAt(pos) < '0' || src.charAt(pos) > '9') {
                    throw new IllegalArgumentException("Invalid JSON fraction at index " + pos);
                }
                while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') pos++;
            }
            if (peek('e') || peek('E')) {
                isFloat = true;
                pos++;
                if (peek('+') || peek('-')) pos++;
                if (pos >= src.length() || src.charAt(pos) < '0' || src.charAt(pos) > '9') {
                    throw new IllegalArgumentException("Invalid JSON exponent at index " + pos);
                }
                while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') pos++;
            }
            String token = src.substring(start, pos);
            return isFloat ? Double.valueOf(token) : Long.valueOf(token);
        }

        private boolean peek(char expected) {
            return pos < src.length() && src.charAt(pos) == expected;
        }

        private void expect(char expected) {
            if (pos >= src.length() || src.charAt(pos) != expected) {
                throw new IllegalArgumentException("Expected '" + expected + "' at index " + pos);
            }
            pos++;
        }
    }

    private static String asString(Object value) {
        return value instanceof String ? (String) value : "";
    }

    @SuppressWarnings("unchecked")
    public static ParsedExchange parseExchange(String raw) {
        Object parsed = new JsonParser(raw).parse();
        if (!(parsed instanceof Map)) {
            throw new IllegalArgumentException("Expected top-level JSON object");
        }
        Map<String, Object> root = (Map<String, Object>) parsed;
        String schemaVersion = asString(root.get("schema_version"));
        if (!EXPECTED_SCHEMA.equals(schemaVersion)) {
            throw new IllegalArgumentException("Unsupported interop schema; expected " + EXPECTED_SCHEMA);
        }
        String targetSHA256 = asString(root.get("target_sha256"));
        Object rawFunctions = root.get("functions");
        if (!(rawFunctions instanceof List)) {
            throw new IllegalArgumentException("Missing 'functions' array in interop JSON");
        }
        List<ParsedFunction> functions = new ArrayList<>();
        for (Object item : (List<Object>) rawFunctions) {
            if (!(item instanceof Map)) continue;
            Map<String, Object> fnObj = (Map<String, Object>) item;
            String entryAddress = asString(fnObj.get("entry_address")).trim();
            if (entryAddress.isEmpty()) continue;
            String renamedName = asString(fnObj.get("renamed_name")).trim();

            List<String> comments = new ArrayList<>();
            Object rawComments = fnObj.get("comments");
            if (rawComments instanceof List) {
                for (Object cObj : (List<Object>) rawComments) {
                    String piece = asString(cObj).trim();
                    if (!piece.isEmpty()) {
                        comments.add(piece);
                    }
                }
            }

            List<ParsedBookmark> bookmarks = new ArrayList<>();
            Object rawBookmarks = fnObj.get("bookmarks");
            if (rawBookmarks instanceof List) {
                for (Object bmObj : (List<Object>) rawBookmarks) {
                    if (!(bmObj instanceof Map)) continue;
                    Map<String, Object> bmMap = (Map<String, Object>) bmObj;
                    String bmAddress = asString(bmMap.get("address")).trim();
                    String category = asString(bmMap.get("category")).trim();
                    String comment = asString(bmMap.get("comment")).trim();
                    String source = asString(bmMap.get("source")).trim();
                    if (!comment.isEmpty()) {
                        bookmarks.add(new ParsedBookmark(
                            bmAddress.isEmpty() ? entryAddress : bmAddress,
                            category.isEmpty() ? "UnbinInterop" : category,
                            comment,
                            source
                        ));
                    }
                }
            }

            functions.add(new ParsedFunction(
                entryAddress,
                renamedName,
                Collections.unmodifiableList(comments),
                Collections.unmodifiableList(bookmarks)
            ));
        }
        return new ParsedExchange(schemaVersion, targetSHA256, Collections.unmodifiableList(functions));
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("Expected " + EXPECTED_SCHEMA + " JSON path");
        }
        File input = new File(args[0]);
        if (!input.isFile()) {
            throw new IllegalArgumentException("Interop JSON file not found: " + input.getPath());
        }
        String raw = new String(Files.readAllBytes(input.toPath()), StandardCharsets.UTF_8);
        ParsedExchange exchange = parseExchange(raw);

        int appliedRenames = 0;
        int appliedComments = 0;
        int appliedBookmarks = 0;
        BookmarkManager bookmarkManager = currentProgram.getBookmarkManager();
        for (ParsedFunction rec : exchange.functions) {
            if (monitor.isCancelled()) break;
            Address addr = toAddr(rec.entryAddress);
            if (addr == null) continue;
            Function fn = currentProgram.getFunctionManager().getFunctionAt(addr);
            if (fn == null) continue;

            if (!rec.renamedName.isEmpty() && !rec.renamedName.equals(fn.getName())) {
                fn.setName(rec.renamedName, SourceType.USER_DEFINED);
                appliedRenames++;
            }

            if (!rec.comments.isEmpty()) {
                String combined = String.join("\n", rec.comments);
                currentProgram.getListing().setComment(addr, CommentType.PLATE, combined);
                appliedComments++;
                if (rec.bookmarks.isEmpty()) {
                    String preview = combined.substring(0, Math.min(120, combined.length()));
                    bookmarkManager.setBookmark(addr, "Note", "UnbinInterop", preview);
                    appliedBookmarks++;
                }
            }

            for (ParsedBookmark bm : rec.bookmarks) {
                Address bmAddr = toAddr(bm.address);
                if (bmAddr == null) bmAddr = addr;
                String preview = bm.comment.substring(0, Math.min(256, bm.comment.length()));
                bookmarkManager.setBookmark(bmAddr, "Note", bm.category, preview);
                appliedBookmarks++;
            }
        }
        println(
            "UNBIN_INTEROP_IMPORTED renames=" + appliedRenames
                + " comments=" + appliedComments
                + " bookmarks=" + appliedBookmarks
        );
    }

    private static String escapeJson(String value) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && "--parse-summary".equals(args[0])) {
            File input = new File(args[1]);
            if (!input.isFile()) {
                throw new IllegalArgumentException("Interop JSON file not found: " + input.getPath());
            }
            String raw = new String(Files.readAllBytes(input.toPath()), StandardCharsets.UTF_8);
            ParsedExchange exchange = parseExchange(raw);
            StringBuilder out = new StringBuilder("{");
            out.append("\"schema_version\":").append(escapeJson(exchange.schemaVersion)).append(',');
            out.append("\"target_sha256\":").append(escapeJson(exchange.targetSHA256)).append(',');
            out.append("\"function_count\":").append(exchange.functions.size()).append(',');
            out.append("\"functions\":[");
            for (int i = 0; i < exchange.functions.size(); i++) {
                if (i > 0) out.append(',');
                ParsedFunction fn = exchange.functions.get(i);
                out.append('{');
                out.append("\"entry_address\":").append(escapeJson(fn.entryAddress)).append(',');
                out.append("\"renamed_name\":").append(escapeJson(fn.renamedName)).append(',');
                out.append("\"comments_count\":").append(fn.comments.size()).append(',');
                out.append("\"bookmarks_count\":").append(fn.bookmarks.size()).append(',');
                out.append("\"bookmark_categories\":[");
                for (int j = 0; j < fn.bookmarks.size(); j++) {
                    if (j > 0) out.append(',');
                    out.append(escapeJson(fn.bookmarks.get(j).category));
                }
                out.append("]}");
            }
            out.append("]}");
            System.out.println(out.toString());
            return;
        }
        System.err.println("Usage: ImportAnnotations --parse-summary <interop-json-path>");
        System.exit(2);
    }
}
