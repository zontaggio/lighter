<?php
// Render the transactional templates with fixed inputs and no deliveries.
$url='https://example.com/verify';
foreach([
    'test'=>['test',[]],
    'reset_password'=>['reset-password',['url'=>$url,'count'=>60]],
    'email_verification'=>['email-verification',['url'=>$url]],
    'email_change_verification'=>['email-change-verification',['verificationCode'=>'123456','newEmail'=>'user@example.com','expiryMinutes'=>10]],
    'invitation_link'=>['invitation-link',['invitation_link'=>$url,'team'=>'Example']],
] as $name=>[$view,$args]){
 echo json_encode(['name'=>$name,'html'=>view('emails.'.$view,$args)->render()],JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR)."\n";
}
