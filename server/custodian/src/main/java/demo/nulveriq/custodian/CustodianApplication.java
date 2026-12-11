package demo.nulveriq.custodian;

import demo.nulveriq.common.ApiExceptionHandler;
import demo.nulveriq.common.HpkeKey;
import demo.nulveriq.common.LocalGuardFilter;
import java.nio.file.Path;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;

@SpringBootApplication
@Import(ApiExceptionHandler.class)
public class CustodianApplication {
    public static void main(String[] args) {
        SpringApplication.run(CustodianApplication.class, args);
    }

    @Bean
    LocalGuardFilter localGuardFilter(@Value("${nq.public-origin}") String origin) {
        return new LocalGuardFilter(origin);
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    HpkeKey shareKey(@Value("${nq.data-dir}") String dataDir) {
        return HpkeKey.loadOrCreate(Path.of(dataDir, "share-key.txt"));
    }
}
