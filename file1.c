#include<stdio.h>
void main(){
    FILE *fp;
    char name[50];
    fp=fopen("file.txt","w");
    printf("enter the name:");
    scanf("%s",name);
    fprintf(fp,"%s",name);
    fclose(fp);
    fp=fopen("file.txt","r");
    fscanf(fp,"%s",name);
    printf("The name is %s",name);
    fclose(fp);
}