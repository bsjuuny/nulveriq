package demo.nulveriq.shop;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.lang.reflect.Type;
import org.springframework.core.MethodParameter;
import org.springframework.http.HttpInputMessage;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.servlet.mvc.method.annotation.RequestBodyAdviceAdapter;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Revoking or replacing a passkey also ends the sessions it opened, so a lost device does not stay signed in.
 * Checked when a request arrives and again after its body is read, so holding the body back gains nothing.
 */
@ControllerAdvice
public class RevokedSessionGuard extends RequestBodyAdviceAdapter implements HandlerInterceptor, WebMvcConfigurer {
    private final RecoveryService recovery;

    public RevokedSessionGuard(RecoveryService recovery) {
        this.recovery = recovery;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(this).addPathPatterns("/api/**");
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        HttpSession session = request.getSession(false);
        if (session == null || !(session.getAttribute(SessionValues.CREDENTIAL) instanceof String credential)) return true;
        if (!recovery.holds((String) session.getAttribute(SessionValues.USER), credential)) session.invalidate();
        return true;
    }

    @Override
    public boolean supports(MethodParameter parameter, Type type, Class<? extends HttpMessageConverter<?>> converter) {
        return true;
    }

    @Override
    public Object afterBodyRead(Object body, HttpInputMessage message, MethodParameter parameter, Type type,
            Class<? extends HttpMessageConverter<?>> converter) {
        preHandle(((ServletRequestAttributes) RequestContextHolder.currentRequestAttributes()).getRequest(), null, null);
        return body;
    }
}
