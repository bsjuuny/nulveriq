package demo.nulveriq.common;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Set;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Two browser-side protections for services that only listen on the loopback interface:
 * the Host header must name loopback (blocks DNS rebinding), and a state-changing request that
 * carries an Origin must come from this service's own public origin (blocks CSRF).
 * A request without Origin is a non-browser caller and has to authenticate on its own.
 */
public class LocalGuardFilter extends OncePerRequestFilter {
    private static final Set<String> SAFE = Set.of("GET", "HEAD", "OPTIONS");
    private static final int MAX_BODY_BYTES = 64 * 1024;
    private final String publicOrigin;

    public LocalGuardFilter(String publicOrigin) {
        this.publicOrigin = publicOrigin;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String host = request.getServerName();
        if (!"127.0.0.1".equals(host) && !"localhost".equals(host)) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        String origin = request.getHeader("Origin");
        if (!SAFE.contains(request.getMethod()) && origin != null && !origin.equals(publicOrigin)) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        if (request.getContentLengthLong() > MAX_BODY_BYTES) {
            response.sendError(413);
            return;
        }
        response.setHeader("Cache-Control", "no-store");
        chain.doFilter(limited(request), response);
    }

    /** Counts bytes as they are read, which covers chunked bodies that declare no length. */
    private static HttpServletRequest limited(HttpServletRequest request) {
        return new HttpServletRequestWrapper(request) {
            private ServletInputStream stream;

            @Override
            public ServletInputStream getInputStream() throws IOException {
                if (stream == null) stream = capped(super.getInputStream());
                return stream;
            }
        };
    }

    private static ServletInputStream capped(ServletInputStream source) {
        return new ServletInputStream() {
            private int total;

            @Override
            public int read() throws IOException {
                int value = source.read();
                if (value >= 0) count(1);
                return value;
            }

            @Override
            public int read(byte[] buffer, int offset, int length) throws IOException {
                int read = source.read(buffer, offset, length);
                if (read > 0) count(read);
                return read;
            }

            private void count(int bytes) throws IOException {
                total += bytes;
                if (total > MAX_BODY_BYTES) throw new IOException("request body too large");
            }

            @Override public boolean isFinished() { return source.isFinished(); }
            @Override public boolean isReady() { return source.isReady(); }
            @Override public void setReadListener(ReadListener listener) { source.setReadListener(listener); }
        };
    }
}
