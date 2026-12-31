package dev.handsal.signer;

import static org.junit.Assert.assertTrue;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

/** Every step and question of the run has its words in the app, in both languages. */
public class AppStringsTest {
    @Test public void everyStepAndQuestionHasItsText() throws Exception {
        JSONArray steps = Repo.json("signer/android/shared/run.json").getJSONArray("steps");
        for (String values : new String[] {"values", "values-es"}) {
            String strings = Repo.read("signer/android/devicetest/src/main/res/" + values + "/strings.xml");
            for (int i = 0; i < steps.length(); i++) {
                JSONObject step = steps.getJSONObject(i);
                String name = "step_" + step.getString("id").replace('-', '_');
                assertTrue(values + " " + name, strings.contains("name=\"" + name + "\""));
                JSONArray ask = step.optJSONArray("ask");
                for (int q = 0; ask != null && q < ask.length(); q++) {
                    assertTrue(values, strings.contains("name=\"question_" + ask.getString(q) + "\""));
                }
            }
        }
    }
}
