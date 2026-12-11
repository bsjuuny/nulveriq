package demo.nulveriq.carrier;

import demo.nulveriq.common.ApiExceptionHandler;
import demo.nulveriq.common.LocalGuardFilter;
import java.nio.file.Path;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
@Import(ApiExceptionHandler.class)
public class CarrierApplication {
    public static void main(String[] args) {
        SpringApplication.run(CarrierApplication.class, args);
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
    DeliveryCrypto deliveryCrypto(@Value("${nq.data-dir}") String dataDir, CustodianClient custodian) {
        return DeliveryCrypto.loadOrCreate(Path.of(dataDir, "delivery-key.txt"), custodian);
    }
}
