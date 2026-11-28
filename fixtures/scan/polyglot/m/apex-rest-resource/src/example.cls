@RestResource(urlMapping='/Account/*')
global with sharing class AccountResource {}
@RestResource(urlMapping = '/v1/users/*')
global class UserResource {}
@HttpGet
global static Account doGet() { return null; }
@HttpPost
global static String doPost(String name) { return name; }
@HttpPut
global static void doPut() {}
@HttpPatch
global static void doPatch() {}
@HttpDelete
global static void doDelete() {}
@HttpHead
global static void doHead() {}
public without sharing class AdminOps {}
global with sharing class SafeOps {}
@AuraEnabled(cacheable=true)
public static List<Account> getAccounts() { return null; }