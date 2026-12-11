package demo.nulveriq.issuer;

import java.time.LocalDate;
import java.util.List;

/** Fictional people. Picking one stands in for a real identity check, which this demo does not perform. */
public record Persona(String id, String label, String name, LocalDate birthDate) {
    public static final List<Persona> ALL = List.of(
            new Persona("adult", "가상 인물 A (성인)", "김가상", LocalDate.of(1990, 3, 14)),
            new Persona("minor", "가상 인물 B (미성년)", "이모의", LocalDate.of(2012, 8, 2)),
            new Persona("adult2", "가상 인물 C (성인)", "박예시", LocalDate.of(1985, 11, 5)));
}
