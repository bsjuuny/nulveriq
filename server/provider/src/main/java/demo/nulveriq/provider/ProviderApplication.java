package demo.nulveriq.provider;

import demo.nulveriq.common.ApiExceptionHandler;
import demo.nulveriq.common.LocalGuardFilter;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;

/** One program, run once as the fictional telecom and once as the fictional bank. */
@SpringBootApplication
@Import(ApiExceptionHandler.class)
public class ProviderApplication {
    public static void main(String[] args) {
        SpringApplication.run(ProviderApplication.class, args);
    }

    @Bean
    LocalGuardFilter localGuardFilter(@Value("${nq.public-origin}") String origin) {
        return new LocalGuardFilter(origin);
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }
}
