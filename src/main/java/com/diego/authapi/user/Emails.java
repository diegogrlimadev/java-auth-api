package com.diego.authapi.user;

import java.util.Locale;

public class Emails {
    private Emails() { }

    /** O mesmo e-mail precisa ter sempre a mesma forma no banco e na busca. */
    public static String normalize(String email) {
        return email.strip().toLowerCase(Locale.ROOT);
    }

}
