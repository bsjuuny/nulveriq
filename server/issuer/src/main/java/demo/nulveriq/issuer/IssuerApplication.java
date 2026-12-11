package demo.nulveriq.issuer;

import demo.nulveriq.common.ApiExceptionHandler;
import demo.nulveriq.common.LocalGuardFilter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;

@SpringBootApplication
@Import(ApiExceptionHandler.class)
public class IssuerApplication {
    public static void main(String[] args) {
        SpringApplication.run(IssuerApplication.class, args);
    }

    @Bean
    LocalGuardFilter localGuardFilter(@Value("${nq.public-origin}") String origin) {
        return new LocalGuardFilter(origin);
    }
}
